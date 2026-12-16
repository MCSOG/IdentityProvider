<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\LoginRequestRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Logger;

/**
 * The QQ-bot sign-in code: the browser asks for one and then polls its state.
 *
 *   POST /oauth/create_login_code   start a sign-in
 *   GET  /oauth/login_status        poll it
 *
 * The caller gets a `poll_secret` together with the code, and only a poller that
 * presents it is answered — a code is the property of the browser that created
 * it. The code itself carries no client identity: the QQ number is filled in by
 * the robot, which writes the `login_requests` row directly, and a verified code
 * ends in an IdP session for the polling browser.
 */
final class LoginCodeController
{
    public function __construct(private readonly Request $request)
    {
    }

    public function createLoginCode(): void
    {
        $clientId = $this->request->str('client_id');
        $redirectUri = $this->request->str('redirect_uri');
        // A relative target keeps the browser on this site (the sign-in page
        // sends the path it wants to come back to). An absolute one is where the
        // browser is sent after signing in, so it must be a callback that the
        // client has registered — otherwise whoever created the code could
        // point somebody else's browser anywhere.
        if ($redirectUri !== '') {
            if (preg_match('#^https?://#i', $redirectUri) === 1) {
                $client = $clientId === '' ? null : ClientRepository::find($clientId);
                if ($client === null || !ClientRepository::redirectUriAllowed($client, $redirectUri)) {
                    Response::oauthError('invalid_redirect_uri', 'redirect_uri is not registered for this client.');
                    return;
                }
            } elseif ($redirectUri[0] !== '/' || str_starts_with($redirectUri, '//')) {
                Response::oauthError('invalid_redirect_uri', 'redirect_uri must be an absolute URL or a relative path.');
                return;
            }
        }
        $ip = (string) $this->request->ip();
        if (!Logger::rateLimit('create_login_code:ip:' . $ip, 30, 60)) {
            Response::oauthError('rate_limit_exceeded', 'Too many requests.', 429);
            return;
        }
        if (!Logger::rateLimit('create_login_code:' . ($clientId !== '' ? $clientId : 'anon') . ':' . $ip, 20, 60)) {
            Response::oauthError('rate_limit_exceeded', 'Too many requests.', 429);
            return;
        }

        // The caller gets the secret once; only a poller that presents it can
        // consume the code (see LoginRequestRepository::pollSecretMatches).
        $pollSecret = Crypto::token(16);
        $meta = $this->request->input('meta');
        $metaArr = is_array($meta) ? $meta : [];
        $mode = trim($this->request->str('mode'));
        if ($mode !== '' && !isset($metaArr['mode'])) {
            $metaArr['mode'] = $mode;
        }
        $loginCode = LoginRequestRepository::create(
            $clientId,
            $redirectUri,
            $metaArr,
            $pollSecret
        );

        Response::json([
            'login_code' => $loginCode,
            'poll_secret' => $pollSecret,
            'expires_in' => LoginRequestRepository::CODE_TTL,
        ]);
    }

    public function loginStatus(): void
    {
        $loginCode = trim($this->request->str('login_code'));
        $pollSecret = trim((string) ($this->request->header('X-Poll-Secret') ?? ''));
        if ($pollSecret === '') {
            $pollSecret = trim($this->request->str('poll_secret'));
        }
        if ($loginCode === '') {
            Response::oauthError('invalid_request', 'login_code is required.');
            return;
        }
        if (!Logger::rateLimit('login_status:' . $this->request->ip(), 120, 60)) {
            Response::oauthError('rate_limit_exceeded', 'Too many requests.', 429);
            return;
        }

        $row = LoginRequestRepository::findByCode($loginCode);
        if ($row === null) {
            Response::oauthError('not_found', 'Unknown login_code.', 404);
            return;
        }

        $meta = LoginRequestRepository::meta($row);

        // A login code carries a browser session for whoever polls it, so the
        // poll must prove it is the party that created the code.
        if (!LoginRequestRepository::pollSecretMatches($row, $pollSecret)) {
            Response::oauthError('invalid_request', 'Invalid poll_secret.', 403);
            return;
        }

        $status = LoginRequestRepository::effectiveStatus($row);
        $payload = [
            'status' => $status,
            'expires_at' => $row['expires_at'],
        ];

        if ($status === 'verified') {
            // Deliver the session exactly once.
            if (!LoginRequestRepository::claimVerified($row)) {
                Response::json(['status' => 'consumed', 'expires_at' => $row['expires_at']]);
                return;
            }

            $qqId = (int) $row['qq_id'];
            $user = UserRepository::findOrCreateByQq($qqId);
            if (!UserRepository::isActive($user)) {
                Logger::audit('login_code_disabled_account', (string) $user['id'], null, $this->request->ip());
                Response::oauthError('access_denied', 'This account is disabled.', 403);
                return;
            }

            SessionManager::login((int) $user['id']);
            $redirect = (string) ($meta['redirect_uri'] ?? ($row['redirect_uri'] ?? '/account'));
            if ($redirect === '') {
                $redirect = '/account';
            }
            $mode = (string) ($meta['mode'] ?? '');
            if ($mode === 'recovery' || $mode === 'recover' || $this->isRecoveryRedirect($redirect)) {
                $_SESSION['qq_recovery_uid'] = (int) $user['id'];
                $_SESSION['qq_recovery_until'] = time() + 600;
            }
            $payload['qq_id'] = $qqId;
            $payload['redirect'] = $redirect;
        }

        Response::json($payload);
    }

    private function isRecoveryRedirect(string $redirect): bool
    {
        $parts = parse_url($redirect);
        if (!is_array($parts) || ($parts['path'] ?? '') !== '/account') {
            return false;
        }
        parse_str((string) ($parts['query'] ?? ''), $query);
        return isset($query['reset_password']) && (string) $query['reset_password'] !== '' && (string) $query['reset_password'] !== '0';
    }
}
