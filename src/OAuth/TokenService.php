<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;

/**
 * Token endpoint, revocation, introspection and userinfo.
 *
 * Supported grants:
 *   authorization_code                     (always)
 *   refresh_token                          (always)
 *   urn:ietf:params:oauth:grant-type:device_code
 *   password                               (OAuth 2.0 profile only)
 *   client_credentials                     (OAuth 2.0 profile, confidential clients)
 *
 * The client's `protocol_version` decides which rules apply (Admin →
 * Applications): an 'oauth21' client may only use authorization_code,
 * refresh_token and the device grant, so password and client_credentials are
 * rejected for it (RFC 9700). Both profiles share these endpoints.
 */
final class TokenService
{
    /**
     * @param string|null $profile force a protocol profile instead of following
     *                             the client's setting
     */
    public function __construct(
        private readonly Request $request,
        private readonly ?string $profile = null
    ) {
    }

    public function token(): void
    {
        $grantType = $this->request->str('grant_type');
        if ($grantType === '') {
            Response::oauthError('invalid_request', 'grant_type is required.');
            return;
        }

        // The protocol profile is a per-client setting, so the check for grants
        // that OAuth 2.1 removed lives inside the grants themselves — each one
        // authenticates the client first.
        match ($grantType) {
            'authorization_code' => $this->authorizationCodeGrant(),
            'refresh_token' => $this->refreshTokenGrant(),
            'password' => $this->passwordGrant(),
            'client_credentials' => $this->clientCredentialsGrant(),
            'urn:ietf:params:oauth:grant-type:device_code' => (new DeviceFlow($this->request))->poll(),
            default => Response::oauthError('unsupported_grant_type', 'Unsupported grant_type: ' . $grantType),
        };
    }


    private function authorizationCodeGrant(): void
    {
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }
        if (!ClientRepository::allowsGrant($client, 'authorization_code')) {
            Response::oauthError('unauthorized_client', 'This client may not use the authorization_code grant.');
            return;
        }

        $code = $this->request->str('code');
        if ($code === '') {
            Response::oauthError('invalid_request', 'code is required.');
            return;
        }

        $row = Database::one('SELECT * FROM oauth_codes WHERE code_hash = :h', [':h' => Crypto::hash($code)]);
        if ($row === null) {
            Response::oauthError('invalid_grant', 'The authorization code is invalid.');
            return;
        }
        if ((int) $row['used'] === 1) {
            Response::oauthError('invalid_grant', 'The authorization code has already been used.');
            return;
        }
        if (Clock::ts((string) $row['expires_at']) < time()) {
            Response::oauthError('invalid_grant', 'The authorization code has expired.');
            return;
        }
        if (!hash_equals((string) $row['client_id'], (string) $client['client_id'])) {
            Response::oauthError('invalid_grant', 'The authorization code was issued to another client.');
            return;
        }
        $redirectUri = $this->request->str('redirect_uri');
        if ((string) $row['redirect_uri'] !== '' && !hash_equals((string) $row['redirect_uri'], $redirectUri)) {
            Response::oauthError('invalid_grant', 'redirect_uri mismatch.');
            return;
        }
        // Public clients always require PKCE; confidential clients require it
        // whenever the authorization code was issued with a code_challenge.
        $challenge = (string) ($row['code_challenge'] ?? '');
        if (!ClientRepository::isConfidential($client) && $challenge === '') {
            Response::oauthError('invalid_grant', 'PKCE verification failed.');
            return;
        }
        if ($challenge !== ''
            && !Pkce::verify($challenge, $row['code_challenge_method'] ?? null, $this->request->str('code_verifier'))) {
            Response::oauthError('invalid_grant', 'PKCE verification failed.');
            return;
        }

        // Atomically consume the code (prevents replay / races).
        $consumed = Database::execute('UPDATE oauth_codes SET used = 1 WHERE id = :id AND used = 0', [':id' => (int) $row['id']]);
        if ($consumed === 0) {
            Response::oauthError('invalid_grant', 'The authorization code has already been used.');
            return;
        }

        $scopes = Scope::decode($row['scope']);
        $userId = (int) $row['user_id'];
        // A disabled account must not be able to complete a grant that was
        // started while it was still active.
        if (!UserRepository::isActiveId($userId)) {
            Logger::audit('token_denied_disabled_user', (string) $userId, (string) $client['client_id'], $this->request->ip(), ['grant' => 'authorization_code']);
            Response::oauthError('invalid_grant', 'The account is disabled.');
            return;
        }
        // Consent revoked after code issuance must prevent token minting.
        if (!ConsentRepository::covers($scopes, ConsentRepository::grantedScopes($userId, (string) $client['client_id']))) {
            Logger::audit('token_denied_consent_revoked', (string) $userId, (string) $client['client_id'], $this->request->ip(), ['grant' => 'authorization_code']);
            Response::oauthError('invalid_grant', 'User consent has been revoked.');
            return;
        }
        Logger::audit('token_issued', (string) $userId, (string) $client['client_id'], $this->request->ip(), ['grant' => 'authorization_code']);

        Response::json($this->buildTokenResponse(
            $client,
            $userId,
            $scopes,
            $row['nonce'] ?? null,
            null,
            isset($row['session_id']) && $row['session_id'] !== null ? (int) $row['session_id'] : null,
            $row['mail_address'] ?? null
        ));
    }

    /**
     * OAuth 2.0 resource owner password credentials (RFC 6749 §4.3).
     *
     * Accounts created by the QQ bot have no password and are rejected here —
     * this grant exists for legacy integrations that still send a password.
     */
    private function passwordGrant(): void
    {
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }
        if (ClientRepository::profileFor($client, $this->profile) === ClientRepository::OAUTH21) {
            Response::oauthError('unsupported_grant_type', 'OAuth 2.1 does not define the password grant.');
            return;
        }
        if (!Config::bool('ALLOW_PASSWORD_GRANT', true)) {
            Response::oauthError('unsupported_grant_type', 'The password grant is disabled.');
            return;
        }
        if (!ClientRepository::allowsGrant($client, 'password')) {
            Response::oauthError('unauthorized_client', 'This client may not use the password grant.');
            return;
        }
        if (!ClientRepository::isConfidential($client)) {
            Response::oauthError('unauthorized_client', 'The password grant requires a confidential client.', 401);
            return;
        }

        $username = trim($this->request->str('username'));
        $password = $this->request->str('password');
        if ($username === '' || $password === '') {
            Response::oauthError('invalid_request', 'username and password are required.');
            return;
        }

        // A budget of *wrong* credentials, not a throughput cap: a client that
        // legitimately mints tokens for many users must not throttle itself out,
        // while guessing stays capped (and the lockout is what answers 429).
        $failKey = 'password_grant_fail:' . $this->request->ip();
        if (Logger::failuresLockedOut($failKey, 20, 300)) {
            Response::oauthError('temporarily_unavailable', 'Too many attempts.', 429);
            return;
        }

        $user = str_contains($username, '@')
            ? UserRepository::findByEmail($username)
            : (UserRepository::findByUsername($username) ?? UserRepository::findByEmail($username));

        if (!UserRepository::isActive($user) || !UserRepository::verifyPassword($user, $password)) {
            Logger::recordFailure($failKey, 20, 300);
            Logger::audit('password_grant_failed', $username, (string) $client['client_id'], $this->request->ip());
            Response::oauthError('invalid_grant', 'Invalid resource owner credentials.');
            return;
        }

        $scopes = Scope::normalize(
            Scope::parse($this->request->str('scope')) ?: ['openid', 'profile'],
            ClientRepository::allowedScopes($client)
        );
        if ($scopes === []) {
            Response::oauthError('invalid_scope', 'No requested scope is permitted for this client.');
            return;
        }
        $userId = (int) $user['id'];

        // This grant reads account data without the user ever seeing a consent
        // screen, so it may only use scopes that user already approved for this
        // client (`openid`/`sub` need none, exactly like on /oauth/authorize).
        if (!ConsentRepository::covers($scopes, ConsentRepository::grantedScopes($userId, (string) $client['client_id']))) {
            Logger::audit('password_grant_consent_required', (string) $userId, (string) $client['client_id'], $this->request->ip(), ['scope' => $scopes]);
            Response::oauthError(
                'consent_required',
                'The user has not confirmed these scopes; send the browser to /oauth/authorize first.',
                403
            );
            return;
        }

        Logger::audit('token_issued', (string) $userId, (string) $client['client_id'], $this->request->ip(), ['grant' => 'password']);

        Response::json($this->buildTokenResponse(
            $client,
            $userId,
            $scopes,
            null,
            null,
            null,
            Scope::has($scopes, 'mail') ? MailboxRepository::firstAddress($userId) : null
        ));
    }

    /**
     * OAuth 2.0 client credentials (RFC 6749 §4.4).
     *
     * The token is not tied to a user and never carries a refresh token.
     */
    private function clientCredentialsGrant(): void
    {
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }
        if (ClientRepository::profileFor($client, $this->profile) === ClientRepository::OAUTH21) {
            Response::oauthError('unsupported_grant_type', 'OAuth 2.1 does not define the client_credentials grant.');
            return;
        }
        if (!Config::bool('ALLOW_CLIENT_CREDENTIALS', true)) {
            Response::oauthError('unsupported_grant_type', 'The client_credentials grant is disabled.');
            return;
        }
        if (!ClientRepository::allowsGrant($client, 'client_credentials')) {
            Response::oauthError('unauthorized_client', 'This client may not use the client_credentials grant.');
            return;
        }
        if (!ClientRepository::isConfidential($client)) {
            Response::oauthError('unauthorized_client', 'The client_credentials grant requires a confidential client.', 401);
            return;
        }

        $scopes = Scope::normalize(Scope::parse($this->request->str('scope')), ClientRepository::allowedScopes($client));
        if ($scopes === []) {
            Response::oauthError('invalid_scope', 'No requested scope is permitted for this client.');
            return;
        }
        Logger::audit('token_issued', null, (string) $client['client_id'], $this->request->ip(), ['grant' => 'client_credentials']);

        Response::json($this->buildTokenResponse($client, null, $scopes, null, null, null, null, false));
    }

    private function refreshTokenGrant(): void
    {
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }
        if (!ClientRepository::allowsGrant($client, 'refresh_token')) {
            Response::oauthError('unauthorized_client', 'This client may not use the refresh_token grant.');
            return;
        }

        $token = $this->request->str('refresh_token');
        if ($token === '') {
            Response::oauthError('invalid_request', 'refresh_token is required.');
            return;
        }

        $hash = Crypto::hash($token);
        $requestedScopeRaw = trim($this->request->str('scope'));
        $ip = $this->request->ip();

        // Serialize rotation & reuse detection on the refresh token row so
        // concurrent reuse cannot leave newly minted tokens valid.
        $result = Database::transaction(function () use ($client, $hash, $requestedScopeRaw, $ip): array {
            $row = Database::one(
                'SELECT * FROM oauth_refresh_tokens WHERE token_hash = :h FOR UPDATE',
                [':h' => $hash]
            );
            if ($row === null) {
                return ['ok' => false, 'error' => 'invalid_grant', 'description' => 'The refresh token is invalid.'];
            }
            if (!hash_equals((string) $row['client_id'], (string) $client['client_id'])) {
                return ['ok' => false, 'error' => 'invalid_grant', 'description' => 'The refresh token was issued to another client.'];
            }
            // A refresh token that belongs to no user (client_credentials) can never be refreshed.
            if (empty($row['user_id'])) {
                return ['ok' => false, 'error' => 'invalid_grant', 'description' => 'The refresh token is invalid.'];
            }

            $userId = (int) $row['user_id'];
            $clientId = (string) $row['client_id'];
            $origSessionId = isset($row['session_id']) && $row['session_id'] !== null ? (int) $row['session_id'] : null;

            if ((int) $row['revoked'] === 1) {
                // Replay of a rotated/revoked token: revoke the family inside
                // this transaction and commit before returning invalid_grant.
                $this->revokeFamily($clientId, $userId, $origSessionId, $hash);
                return [
                    'ok' => false,
                    'error' => 'invalid_grant',
                    'description' => 'The refresh token has been revoked.',
                    'audit' => ['refresh_token_reuse_detected', (string) $userId, $clientId, $ip, []],
                ];
            }
            if (Clock::ts((string) $row['expires_at']) < time()) {
                return ['ok' => false, 'error' => 'invalid_grant', 'description' => 'The refresh token has expired.'];
            }
            if (!UserRepository::isActiveId($userId)) {
                $this->revokeFamily($clientId, $userId, $origSessionId, $hash);
                return [
                    'ok' => false,
                    'error' => 'invalid_grant',
                    'description' => 'The account is disabled.',
                    'audit' => ['token_denied_disabled_user', (string) $userId, $clientId, $ip, ['grant' => 'refresh_token']],
                ];
            }

            $origScopes = Scope::decode($row['scope']);
            if ($requestedScopeRaw !== '') {
                $requestedScopes = Scope::parse($requestedScopeRaw);
                if ($requestedScopes === [] || array_diff($requestedScopes, $origScopes) !== []) {
                    return [
                        'ok' => false,
                        'error' => 'invalid_scope',
                        'description' => 'Requested scope exceeds the original grant.',
                    ];
                }
                $scopes = $requestedScopes;
            } else {
                $scopes = $origScopes;
            }

            // Session binding: offline_access refresh tokens deliberately survive
            // logout; when their original session is gone, mint the refreshed
            // tokens with session_id = null so SESSION_BOUND_TOKENS=true does
            // not immediately reject them as session_ended.
            $sessionId = $origSessionId;
            $isOffline = (int) ($row['offline'] ?? 0) === 1;
            if ($sessionId !== null && !SessionManager::isLive($sessionId)) {
                if (!$isOffline && Config::bool('SESSION_BOUND_TOKENS', false)) {
                    $this->revokeFamily($clientId, $userId, $origSessionId, $hash);
                    return [
                        'ok' => false,
                        'error' => 'invalid_grant',
                        'description' => 'The session behind this refresh token has ended.',
                    ];
                }
                if ($isOffline) {
                    $sessionId = null;
                }
            }

            $rotated = Database::execute(
                'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE id = :id AND revoked = 0',
                [':id' => (int) $row['id']]
            );
            if ($rotated === 0) {
                $this->revokeFamily($clientId, $userId, $origSessionId, $hash);
                return [
                    'ok' => false,
                    'error' => 'invalid_grant',
                    'description' => 'The refresh token has been revoked.',
                    'audit' => ['refresh_token_reuse_detected', (string) $userId, $clientId, $ip, []],
                ];
            }

            $payload = $this->buildTokenResponse(
                $client,
                $userId,
                $scopes,
                null,
                $hash,
                $sessionId,
                $row['mail_address'] ?? null
            );

            return ['ok' => true, 'payload' => $payload];
        });

        if (isset($result['audit'])) {
            [$event, $actor, $auditClientId, $auditIp, $details] = $result['audit'];
            Logger::audit($event, $actor, $auditClientId, $auditIp, $details);
        }

        if (!$result['ok']) {
            Response::oauthError((string) $result['error'], (string) $result['description']);
            return;
        }

        Response::json($result['payload']);
    }

    public function revoke(): void
    {
        $token = $this->request->str('token');
        if ($token === '') {
            Response::oauthError('invalid_request', 'token is required.');
            return;
        }

        // RFC 7009 §2.1: the caller must authenticate. Without this check any
        // anonymous request could revoke another client's tokens.
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        $clientId = (string) $client['client_id'];

        $hash = Crypto::hash($token);

        $access = Database::one('SELECT id, client_id FROM oauth_access_tokens WHERE token_hash = :h', [':h' => $hash]);
        if ($access !== null && hash_equals((string) $access['client_id'], $clientId)) {
            Database::update('oauth_access_tokens', ['revoked' => 1], ['id' => (int) $access['id']]);
        }

        $refresh = Database::one(
            'SELECT id, client_id, user_id, session_id FROM oauth_refresh_tokens WHERE token_hash = :h',
            [':h' => $hash]
        );
        if ($refresh !== null && hash_equals((string) $refresh['client_id'], $clientId)) {
            // Revoking a refresh token invalidates the grant family it belongs to.
            $sessionId = isset($refresh['session_id']) && $refresh['session_id'] !== null ? (int) $refresh['session_id'] : null;
            $this->revokeFamily($clientId, (int) $refresh['user_id'], $sessionId, $hash);
        }

        Logger::audit('token_revoked', null, $clientId, $this->request->ip());
        Response::json(['ok' => true]);
    }

    public function introspect(): void
    {
        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }
        // Introspection discloses token metadata, so a public client (one that
        // proves nothing but its own client_id) is not allowed to call it.
        if (!ClientRepository::isConfidential($client)) {
            Response::oauthError('invalid_client', 'Introspection requires client authentication.', 401);
            return;
        }

        $token = $this->request->str('token');
        if ($token === '') {
            Response::json(['active' => false]);
            return;
        }

        $hash = Crypto::hash($token);
        $row = Database::one('SELECT * FROM oauth_access_tokens WHERE token_hash = :h', [':h' => $hash]);
        if ($row === null || (int) $row['revoked'] === 1 || Clock::ts((string) $row['expires_at']) < time()) {
            Response::json(['active' => false]);
            return;
        }

        $scopes = Scope::decode($row['scope']);
        $callerId = (string) $client['client_id'];
        $ownsToken = hash_equals((string) $row['client_id'], $callerId);
        // Cross-client introspection is restricted strictly to mail infrastructure
        // (a confidential client allowed `mail`) inspecting `mail`-scoped tokens.
        $mailInspector = !$ownsToken
            && Scope::has($scopes, 'mail')
            && Scope::has(ClientRepository::allowedScopes($client), 'mail');
        if (!$ownsToken && !$mailInspector) {
            Logger::audit('introspect_foreign_token', null, $callerId, $this->request->ip(), [
                'token_client_id' => (string) $row['client_id'],
            ]);
            Response::json(['active' => false]);
            return;
        }

        // The IdP session behind this token must still exist, otherwise the
        // relying party would keep a usable token after the user signed out.
        // (Configurable: SESSION_BOUND_TOKENS, default off so that signing out
        // of the IdP does not sign the user out of every application.)
        $sessionId = isset($row['session_id']) && $row['session_id'] !== null ? (int) $row['session_id'] : null;
        if ($sessionId !== null && Config::bool('SESSION_BOUND_TOKENS', false) && !SessionManager::isLive($sessionId)) {
            Database::update('oauth_access_tokens', ['revoked' => 1], ['id' => (int) $row['id']]);
            Response::json(['active' => false]);
            return;
        }

        $userId = empty($row['user_id']) ? null : (int) $row['user_id'];
        $user = $userId === null ? null : UserRepository::find($userId);

        // A disabled or missing account must not keep authenticating through introspection.
        // A token with no user behind it (client_credentials) is unaffected.
        if ($userId !== null && ($user === null || !UserRepository::isActive($user))) {
            Response::json(['active' => false]);
            return;
        }

        $mailAddress = (string) ($row['mail_address'] ?? '');
        if (Scope::has($scopes, 'mail') && $mailAddress !== '') {
            if ($userId === null || $user === null || !MailboxRepository::ownsActiveMailbox($userId, $mailAddress)) {
                Response::json(['active' => false]);
                return;
            }
        }

        // Cross-client mail introspection (Dovecot): require a bound active
        // mailbox and return ONLY minimal mail-auth fields (never username or
        // the full mailbox list).
        if ($mailInspector) {
            if ($userId === null || $mailAddress === '') {
                Response::json(['active' => false]);
                return;
            }
            Response::json([
                'active' => true,
                'scope' => 'mail',
                'sub' => Crypto::hash((string) $userId),
                'email' => $mailAddress,
                'mailbox' => $mailAddress,
                'exp' => Clock::ts((string) $row['expires_at']),
                'iat' => Clock::ts((string) $row['created_at']),
                'token_type' => 'Bearer',
            ]);
            return;
        }

        $payload = [
            'active' => true,
            'scope' => Scope::join($scopes),
            'client_id' => (string) $row['client_id'],
            'exp' => Clock::ts((string) $row['expires_at']),
            'iat' => Clock::ts((string) $row['created_at']),
            'token_type' => 'Bearer',
        ];
        if ($userId !== null) {
            $payload['sub'] = Crypto::hash((string) $userId);
        }

        // Scope-filter all identity claims for the token's own client.
        if ($user !== null) {
            if (Scope::has($scopes, 'profile')) {
                $payload['username'] = (string) $user['username'];
            }
            if (Scope::has($scopes, 'email') && !empty($user['email'])) {
                $payload['email'] = (string) $user['email'];
            }
            if (Scope::has($scopes, 'mail') && $mailAddress !== '') {
                $payload['mailbox'] = $mailAddress;
            }
        }
        Response::json($payload);
    }

    public function userinfo(): void
    {
        $token = $this->request->bearerToken();
        if ($token === null) {
            Response::oauthError('invalid_token', 'missing_bearer_header', 401);
            return;
        }
        $row = Database::one('SELECT * FROM oauth_access_tokens WHERE token_hash = :h', [':h' => Crypto::hash($token)]);
        if ($row === null) {
            Response::oauthError('invalid_token', 'token_not_found', 401);
            return;
        }
        if ((int) $row['revoked'] === 1) {
            Response::oauthError('invalid_token', 'token_revoked', 401);
            return;
        }
        if (Clock::ts((string) $row['expires_at']) < time()) {
            Response::oauthError('invalid_token', 'token_expired', 401);
            return;
        }

        // The IdP session behind this token must still be alive.
        $sessionId = isset($row['session_id']) && $row['session_id'] !== null ? (int) $row['session_id'] : null;
        if ($sessionId !== null && Config::bool('SESSION_BOUND_TOKENS', false) && !SessionManager::isLive($sessionId)) {
            Database::update('oauth_access_tokens', ['revoked' => 1], ['id' => (int) $row['id']]);
            Response::oauthError('invalid_token', 'session_ended', 401);
            return;
        }

        if (empty($row['user_id'])) {
            // client_credentials token: there is no user behind it.
            Response::oauthError('invalid_token', 'no_user_associated', 401);
            return;
        }

        $user = UserRepository::find((int) $row['user_id']);
        if ($user === null) {
            Response::oauthError('invalid_token', 'user_not_found', 401);
            return;
        }
        // A disabled account must stop resolving, even with a live token.
        if (!UserRepository::isActive($user)) {
            Response::oauthError('invalid_token', 'user_disabled', 401);
            return;
        }

        Response::json($this->buildUserinfo($user, Scope::decode($row['scope']), (string) ($row['mail_address'] ?? '')));
    }

    /**
     * Build the OIDC/userinfo claim set for the granted scopes.
     *
     * Scope tiers:
     *   sub     → `sub` only (always present anyway)
     *   id      → same as `sub`: the permanent identifier *is* `sub`
     *   basic   → + display name, `nickname`, `picture`, `updated_at`
     *   openid  → same as `basic` (kept for backwards compatibility)
     *   profile → + `preferred_username`, `bio` / `website`
     *   email   → `email`, `email_verified` (the account's *contact* address)
     *   mail    → + `mailbox`: the administrator-assigned mailbox this grant is
     *             for, i.e. the login name a mail client must use
     *   qq      → `qq`
     *
     * `email` and `mailbox` are two different things on purpose: the contact
     * address is what every `email` consumer sees, the mailbox is only ever
     * handed to the mail client that asked for `mail`. An account therefore
     * never has to publish one to use the other.
     *
     * The account's `username` column is deliberately **not** exposed: the
     * legacy system never returned it, and exposing it leaked the QQ number to
     * every OIDC client. `preferred_username` carries the display name, exactly
     * as the legacy `userinfo` did (and only under the `profile` scope).
     *
     * @param array<string, mixed> $user @param list<string> $scopes
     * @param string $mailAddress mailbox a `mail` grant is bound to, if any
     * @return array<string, mixed>
     */
    public function buildUserinfo(array $user, array $scopes, string $mailAddress = ''): array
    {
        $userId = (int) $user['id'];
        $profile = UserRepository::profile($userId);
        $has = static fn (string $scope): bool => in_array($scope, $scopes, true);

        $identity = $has('basic') || $has('profile') || $has('openid');

        $claims = ['sub' => Crypto::hash((string) $userId)];

        if ($identity) {
            // Legacy fallback when no nickname has been chosen yet. The
            // provisioning path always sets one ("QQ <number>"), so this only
            // applies to accounts created before nicknames were mandatory.
            $displayName = is_string($profile['nickname'] ?? null) && trim((string) $profile['nickname']) !== ''
                ? (string) $profile['nickname']
                : 'User #' . $userId;

            $claims['name'] = $displayName;
            $claims['nickname'] = $displayName;
            if (!empty($profile['avatar_url'])) {
                $claims['picture'] = $profile['avatar_url'];
                // Legacy alias, kept so old clients keep working.
                $claims['profile'] = $profile['avatar_url'];
            }
            $claims['updated_at'] = isset($profile['updated_at']) ? Clock::ts((string) $profile['updated_at']) : time();

            if ($has('profile')) {
                $claims['preferred_username'] = $displayName;
                if (!empty($profile['bio'])) {
                    $claims['bio'] = $profile['bio'];
                    $claims['website'] = $profile['bio'];
                }
            }
        }

        if ($has('email') && !empty($user['email'])) {
            $claims['email'] = $user['email'];
            $claims['email_verified'] = (bool) $user['email_verified'];
        }

        // The mailbox this grant was issued for. A mail client has to log in as
        // exactly this address; giving it a separate claim means it never needs
        // the contact address (which every `email` consumer sees).
        if ($has('mail') && $mailAddress !== '') {
            $claims['mailbox'] = $mailAddress;
        }

        if ($has('qq') && !empty($user['qq_id'])) {
            $claims['qq'] = (int) $user['qq_id'];
        }

        return $claims;
    }

    /**
     * Issue a token response.
     *
     * @param array<string, mixed> $client
     * @param list<string> $scopes
     * @param int|null $userId null for the client_credentials grant
     * @param int|null $sessionId IdP session the tokens belong to
     * @param string|null $mailAddress mailbox a `mail` grant is bound to
     * @param bool $withRefresh false for implicit/hybrid/client_credentials
     * @param string|null $issuedCode authorization code returned in the same response
     * @return array<string, mixed>
     */
    public function buildTokenResponse(
        array $client,
        ?int $userId,
        array $scopes,
        ?string $nonce = null,
        ?string $rotatedFrom = null,
        ?int $sessionId = null,
        ?string $mailAddress = null,
        bool $withRefresh = true,
        ?string $issuedCode = null,
        bool $withIdToken = true
    ): array {
        $offline = $withRefresh && Scope::has($scopes, 'offline_access');
        $accessToken = Crypto::token(32);
        Database::insert('oauth_access_tokens', [
            'token_hash' => Crypto::hash($accessToken),
            'client_id' => (string) $client['client_id'],
            'user_id' => $userId,
            'scope' => json_encode($scopes),
            'session_id' => $sessionId,
            'mail_address' => $mailAddress,
            'expires_at' => Clock::at(time() + Config::int('ACCESS_TOKEN_TTL', 3600)),
            'revoked' => 0,
            'created_at' => Clock::now(),
        ]);

        $response = [
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'expires_in' => Config::int('ACCESS_TOKEN_TTL', 3600),
            'scope' => Scope::join($scopes),
        ];

        if ($offline) {
            $refresh = Crypto::token(32);
            Database::insert('oauth_refresh_tokens', [
                'token_hash' => Crypto::hash($refresh),
                'client_id' => (string) $client['client_id'],
                'user_id' => $userId,
                'scope' => json_encode($scopes),
                'session_id' => $sessionId,
                'mail_address' => $mailAddress,
                'offline' => 1,
                'expires_at' => Clock::at(time() + Config::int('REFRESH_TOKEN_TTL', 2592000)),
                'revoked' => 0,
                'rotation_prev_hash' => $rotatedFrom,
                'created_at' => Clock::now(),
            ]);
            $response['refresh_token'] = $refresh;
        }

        if ($withIdToken && $userId !== null && Scope::has($scopes, 'openid')) {
            $response['id_token'] = $this->idToken(
                $client,
                $userId,
                $scopes,
                $nonce,
                $sessionId,
                $accessToken,
                $issuedCode,
                (string) ($mailAddress ?? '')
            );
        }

        return $response;
    }

    /**
     * Convenience wrapper used by the authorization endpoint for the implicit
     * and hybrid flows.
     *
     * @param array<string, mixed> $client
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function issue(
        array $client,
        ?int $userId,
        array $scopes,
        ?string $nonce = null,
        ?string $rotatedFrom = null,
        bool $withRefresh = true,
        ?string $mailAddress = null,
        ?string $issuedCode = null,
        bool $withIdToken = true
    ): array {
        return $this->buildTokenResponse(
            $client,
            $userId,
            $scopes,
            $nonce,
            $rotatedFrom,
            SessionManager::currentSessionId(),
            $mailAddress,
            $withRefresh,
            $issuedCode,
            $withIdToken
        );
    }

    /**
     * Mint a standalone ID token without issuing an access token (used for
     * `response_type=id_token` and `response_type=code id_token`).
     *
     * @param array<string, mixed> $client
     * @param list<string> $scopes
     */
    public function issueIdToken(
        array $client,
        int $userId,
        array $scopes,
        ?string $nonce = null,
        ?int $sessionId = null,
        ?string $mailAddress = null,
        ?string $issuedCode = null
    ): string {
        return $this->idToken(
            $client,
            $userId,
            $scopes,
            $nonce,
            $sessionId,
            null,
            $issuedCode,
            (string) ($mailAddress ?? '')
        );
    }

    /**
     * @param array<string, mixed> $client
     * @param list<string> $scopes
     */
    private function idToken(
        array $client,
        int $userId,
        array $scopes,
        ?string $nonce,
        ?int $sessionId = null,
        ?string $accessToken = null,
        ?string $issuedCode = null,
        string $mailAddress = ''
    ): string {
        $user = UserRepository::find($userId) ?? [];
        $now = time();
        $claims = [
            'iss' => rtrim(Config::str('OIDC_ISSUER', Config::str('APP_URL')), '/'),
            'sub' => Crypto::hash((string) $userId),
            'aud' => (string) $client['client_id'],
            'iat' => $now,
            'exp' => $now + Config::int('ACCESS_TOKEN_TTL', 3600),
            // Real authentication time: a token minted by a refresh must not
            // claim the user authenticated just now.
            'auth_time' => SessionManager::authTimeFor($sessionId, (int) ($user['id'] ?? $userId)) ?? $now,
        ];
        if ($nonce !== null && $nonce !== '') {
            $claims['nonce'] = $nonce;
        }
        // OIDC Core 3.1.3.6 / 3.3.2.11: bind the ID token to the access token
        // and the code issued in the same response.
        if ($accessToken !== null && $accessToken !== '') {
            $claims['at_hash'] = self::halfHash($accessToken);
        }
        if ($issuedCode !== null && $issuedCode !== '') {
            $claims['c_hash'] = self::halfHash($issuedCode);
        }
        // OIDC session id: lets a relying party match the back-channel logout
        // notification to the session it created.
        if ($sessionId !== null && $sessionId > 0) {
            $claims['sid'] = 's_' . $sessionId;
        }
        foreach ($this->buildUserinfo($user, $scopes, $mailAddress) as $key => $value) {
            if ($key !== 'sub' && $key !== 'updated_at' && $key !== 'bio') {
                $claims[$key] = $value;
            }
        }
        return Jwt::sign($claims);
    }

    /**
     * Left-most half of the SHA-256 hash of a token, base64url encoded
     * (OIDC Core 3.1.3.6).
     */
    private static function halfHash(string $value): string
    {
        $digest = hash('sha256', $value, true);
        return rtrim(strtr(base64_encode(substr($digest, 0, intdiv(strlen($digest), 2))), '+/', '-_'), '=');
    }

    private function revokeFamily(string $clientId, int $userId, ?int $sessionId = null, ?string $tokenHash = null): void
    {
        if ($sessionId !== null && $sessionId > 0) {
            Database::execute(
                'UPDATE oauth_access_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u AND session_id = :s',
                [':c' => $clientId, ':u' => $userId, ':s' => $sessionId]
            );
            Database::execute(
                'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u AND session_id = :s',
                [':c' => $clientId, ':u' => $userId, ':s' => $sessionId]
            );
            // Also revoke any descendants rotated after session_id was cleared (e.g. offline tokens).
            if ($tokenHash !== null && $tokenHash !== '') {
                $this->revokeRotationChain($clientId, $userId, $tokenHash);
            }
            return;
        }

        if ($tokenHash !== null && $tokenHash !== '') {
            $revokedChain = $this->revokeRotationChain($clientId, $userId, $tokenHash);
            Database::execute(
                'UPDATE oauth_access_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u AND session_id IS NULL',
                [':c' => $clientId, ':u' => $userId]
            );
            if ($revokedChain) {
                return;
            }
        }

        Database::execute(
            'UPDATE oauth_access_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u',
            [':c' => $clientId, ':u' => $userId]
        );
        Database::execute(
            'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u',
            [':c' => $clientId, ':u' => $userId]
        );
    }

    /**
     * Walk the rotation_prev_hash chain (both ancestors and descendants) for a
     * refresh token family and mark every token in the chain revoked.
     */
    private function revokeRotationChain(string $clientId, int $userId, string $seedHash): bool
    {
        $queue = [$seedHash];
        $visited = [$seedHash => true];
        $ids = [];

        while ($queue !== []) {
            $current = array_shift($queue);
            $rows = Database::all(
                'SELECT id, token_hash, rotation_prev_hash FROM oauth_refresh_tokens
                  WHERE client_id = :c AND user_id = :u
                    AND (token_hash = :h1 OR rotation_prev_hash = :h2)',
                [':c' => $clientId, ':u' => $userId, ':h1' => $current, ':h2' => $current]
            );
            foreach ($rows as $r) {
                $ids[(int) $r['id']] = true;
                foreach (['token_hash', 'rotation_prev_hash'] as $col) {
                    $next = (string) ($r[$col] ?? '');
                    if ($next !== '' && !isset($visited[$next])) {
                        $visited[$next] = true;
                        $queue[] = $next;
                    }
                }
            }
        }

        if ($ids === []) {
            return false;
        }
        $idList = implode(',', array_map('intval', array_keys($ids)));
        Database::execute("UPDATE oauth_refresh_tokens SET revoked = 1 WHERE id IN ({$idList})");
        return true;
    }
}
