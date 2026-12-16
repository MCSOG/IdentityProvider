<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

use Mcsog\Idp\Domain\EmailRepository;
use Mcsog\Idp\Domain\ExternalProviderRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\UrlPolicy;

/**
 * Shared "sign in / bind with a third-party provider" flow.
 *
 * Drives the upstream OAuth2 handshake and applies the binding policy.
 */
final class ExternalLoginService
{
    public const STATE_TTL = 600;

    /**
     * @return array{ok: bool, authorize_url?: string, error?: string}
     */
    public static function start(string $providerKey, string $purpose, string $nextPath): array
    {
        $provider = ExternalProviderRepository::find($providerKey);
        if ($provider === null || (int) $provider['enabled'] !== 1) {
            return ['ok' => false, 'error' => 'provider_not_found'];
        }

        $isBind = $purpose === 'bind';
        $userId = $isBind ? SessionManager::id() : null;
        if ($isBind && $userId === null) {
            return ['ok' => false, 'error' => 'login_required'];
        }

        SessionManager::start();
        $state = Crypto::token(24);
        $stateHash = Crypto::hash($state);
        $bindSecret = Crypto::token(16);
        if (!isset($_SESSION['ext_oauth_bind']) || !is_array($_SESSION['ext_oauth_bind'])) {
            $_SESSION['ext_oauth_bind'] = [];
        }
        $now = time();
        foreach ($_SESSION['ext_oauth_bind'] as $k => $entry) {
            if (!is_array($entry) || (int) ($entry['exp'] ?? 0) < $now) {
                unset($_SESSION['ext_oauth_bind'][$k]);
            }
        }
        if (count($_SESSION['ext_oauth_bind']) >= 20) {
            $_SESSION['ext_oauth_bind'] = array_slice($_SESSION['ext_oauth_bind'], -19, null, true);
        }
        $_SESSION['ext_oauth_bind'][$stateHash] = [
            'secret' => $bindSecret,
            'state_hash' => $stateHash,
            'exp' => $now + self::STATE_TTL,
        ];

        Database::insert('oauth_external_states', [
            'state_hash' => $stateHash,
            'provider_key' => $providerKey,
            'purpose' => $isBind ? 'bind' : 'login',
            'user_id' => $userId,
            'next_path' => self::safePath($nextPath),
            'expires_at' => Clock::at($now + self::STATE_TTL),
            'consumed' => 0,
            'created_at' => Clock::now(),
        ]);

        Logger::audit('external_login_started', $userId === null ? null : (string) $userId, null, Logger::clientIp(), [
            'provider' => $providerKey,
            'purpose' => $isBind ? 'bind' : 'login',
        ]);

        return [
            'ok' => true,
            'authorize_url' => ExternalProviderRepository::buildAuthorizeUrl(
                $provider,
                ExternalProviderRepository::redirectUri($provider),
                $state
            ),
        ];
    }

    /**
     * Complete a flow from the upstream callback.
     *
     * @return array{ok: bool, purpose: string, next: string, error?: string, user_id?: int}
     */
    public static function complete(string $state, ?string $code, ?string $error): array
    {
        SessionManager::start();
        $now = time();
        $stateHash = $state === '' ? '' : Crypto::hash($state);

        $bindings = isset($_SESSION['ext_oauth_bind']) && is_array($_SESSION['ext_oauth_bind'])
            ? $_SESSION['ext_oauth_bind']
            : [];
        foreach ($bindings as $k => $entry) {
            if (!is_array($entry) || (int) ($entry['exp'] ?? 0) < $now) {
                unset($bindings[$k]);
            }
        }
        $binding = ($stateHash !== '' && isset($bindings[$stateHash]) && is_array($bindings[$stateHash]))
            ? $bindings[$stateHash]
            : null;
        unset($bindings[$stateHash]);
        $_SESSION['ext_oauth_bind'] = $bindings;

        // Require the callback to arrive in the same browser session that
        // initiated the OAuth flow (prevents login/bind CSRF).
        if ($stateHash === ''
            || $binding === null
            || !is_string($binding['secret'] ?? null)
            || $binding['secret'] === ''
            || !is_string($binding['state_hash'] ?? null)
            || !hash_equals($binding['state_hash'], $stateHash)) {
            return ['ok' => false, 'purpose' => 'login', 'next' => '/account', 'error' => 'invalid_state'];
        }

        $row = Database::one(
            'SELECT * FROM oauth_external_states WHERE state_hash = :h',
            [':h' => $stateHash]
        );
        if ($row === null || (int) $row['consumed'] === 1 || Clock::ts((string) $row['expires_at']) < $now) {
            return ['ok' => false, 'purpose' => 'login', 'next' => '/account', 'error' => 'invalid_state'];
        }
        $consumed = Database::execute(
            'UPDATE oauth_external_states SET consumed = 1 WHERE id = :id AND consumed = 0',
            [':id' => (int) $row['id']]
        );
        if ($consumed !== 1) {
            return ['ok' => false, 'purpose' => 'login', 'next' => '/account', 'error' => 'invalid_state'];
        }

        $purpose = (string) $row['purpose'];
        $next = self::safePath((string) ($row['next_path'] ?? '/account'));

        if ($purpose === 'bind') {
            $currentUser = SessionManager::user();
            $stateUserId = (int) ($row['user_id'] ?? 0);
            if ($currentUser === null || $stateUserId <= 0 || (int) $currentUser['id'] !== $stateUserId) {
                return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'login_required'];
            }
        }

        if ($error !== null && $error !== '') {
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => $error];
        }
        if ($code === null || $code === '') {
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'missing_code'];
        }

        $provider = ExternalProviderRepository::find((string) $row['provider_key']);
        if ($provider === null || (int) $provider['enabled'] !== 1) {
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'provider_unavailable'];
        }

        $providerKey = (string) $provider['provider_key'];
        $redirectUri = ExternalProviderRepository::redirectUri($provider);

        $tokens = ExternalProviderRepository::exchangeCode($provider, $code, $redirectUri);
        if ($tokens === null || empty($tokens['access_token'])) {
            Logger::audit('external_token_exchange_failed', null, null, Logger::clientIp(), ['provider' => $providerKey]);
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'token_exchange_failed'];
        }

        $profile = ExternalProviderRepository::fetchProfile($provider, (string) $tokens['access_token'], $tokens);
        if ($profile === null) {
            Logger::audit('external_profile_fetch_failed', null, null, Logger::clientIp(), ['provider' => $providerKey]);
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'profile_fetch_failed'];
        }

        $providerUserId = $profile['id'];
        $meta = ['name' => $profile['name'], 'avatar' => $profile['avatar']];

        if ($purpose === 'bind') {
            $currentUser = SessionManager::user();
            $userId = (int) ($row['user_id'] ?? 0);
            if ($currentUser === null || $userId <= 0 || (int) $currentUser['id'] !== $userId || UserRepository::find($userId) === null) {
                return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'login_required'];
            }
            $existing = UserRepository::findByExternal($providerKey, $providerUserId);
            if ($existing !== null && (int) $existing['id'] !== $userId) {
                return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'already_linked'];
            }
            $linked = UserRepository::linkExternal($userId, $providerKey, $providerUserId, $profile['email'], $meta);
            if ($linked === false) {
                return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'already_linked'];
            }
            self::fillProfile($userId, $profile, false);
            Logger::audit('external_account_bound', (string) $userId, null, Logger::clientIp(), ['provider' => $providerKey]);
            return ['ok' => true, 'purpose' => $purpose, 'next' => $next, 'user_id' => $userId];
        }

        $user = UserRepository::findByExternal($providerKey, $providerUserId);
        // Linking a brand-new external identity to an existing account by
        // e-mail address alone is an account-takeover vector: anyone who can
        // create a provider account carrying a victim's address would inherit
        // that account. Linking therefore requires an explicit sign-in with the
        // primary credential first, unless an operator opts in.
        if ($user === null
            && Config::bool('EXTERNAL_LOGIN_EMAIL_MATCH', false)
            && !empty($profile['email_verified'])
            && !empty($profile['email'])
        ) {
            $user = UserRepository::findByEmail((string) $profile['email']);
        }
        if ($user === null) {
            // Accounts are only ever created through QQ-bot sign-in. A brand new
            // third-party identity must sign in with QQ first, then link it.
            Logger::audit('external_login_unlinked', null, null, Logger::clientIp(), ['provider' => $providerKey]);
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'account_required'];
        }
        if (!UserRepository::isActive($user)) {
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'account_disabled'];
        }

        $userId = (int) $user['id'];
        $linked = UserRepository::linkExternal($userId, $providerKey, $providerUserId, $profile['email'], $meta);
        if ($linked === false) {
            return ['ok' => false, 'purpose' => $purpose, 'next' => $next, 'error' => 'already_linked'];
        }
        self::fillProfile($userId, $profile, true);

        SessionManager::login($userId);
        Logger::audit('external_login', (string) $userId, null, Logger::clientIp(), ['provider' => $providerKey]);

        return ['ok' => true, 'purpose' => $purpose, 'next' => $next, 'user_id' => $userId];
    }

    /**
     * @param array{id: string, email: ?string, name: ?string, avatar: ?string, raw: array<string, mixed>} $profile
     */
    private static function fillProfile(int $userId, array $profile, bool $setEmail): void
    {
        $user = UserRepository::find($userId);
        if ($user === null) {
            return;
        }
        if ($setEmail && !empty($profile['email']) && empty($user['email'])) {
            $taken = UserRepository::findByEmail((string) $profile['email']);
            if ($taken === null || (int) $taken['id'] === $userId) {
                if (!empty($profile['email_verified'])) {
                    // The provider confirmed the address, so it can become the
                    // primary one straight away.
                    EmailRepository::addVerified($userId, (string) $profile['email']);
                } else {
                    // Never mirror an unconfirmed address into `users.email`:
                    // it stays a contact address until its owner follows the
                    // emailed link, and it must not take the address away from
                    // whoever really owns it either.
                    $added = EmailRepository::add($userId, (string) $profile['email']);
                    if (($added['ok'] ?? false) === true && !empty($added['token'])) {
                        EmailRepository::sendVerification(
                            (string) $profile['email'],
                            (string) $added['token'],
                            (string) $user['username']
                        );
                    }
                    Logger::audit('external_email_unverified', (string) $userId, null, Logger::clientIp(), [
                        'provider' => (string) ($profile['provider_key'] ?? ''),
                    ]);
                }
            }
        }
        $existing = UserRepository::profile($userId);
        if (empty($existing['avatar_url']) && !empty($profile['avatar'])) {
            UserRepository::upsertProfile($userId, ['avatar_url' => $profile['avatar']]);
        }
        if (empty($existing['nickname']) && !empty($profile['name'])) {
            UserRepository::upsertProfile($userId, ['nickname' => $profile['name']]);
        }
    }

    public static function safePath(string $path): string
    {
        return UrlPolicy::safeLocalPath($path);
    }
}
