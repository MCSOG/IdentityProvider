<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Logger;

/**
 * Mail authentication endpoints for a **remote** Dovecot.
 *
 * When Dovecot runs on another machine and cannot reach the IdP database, these
 * endpoints carry the two things it needs over HTTPS:
 *
 *   POST /oauth/mail/verify   passdb  — check a mailbox + app password
 *   GET  /oauth/mail/user     userdb  — home directory, uid/gid, quota
 *   GET  /oauth/mail/export   bulk export for the `passwd-file` sync fallback
 *
 * Requests are authorised with the shared secret `MAIL_AUTH_SECRET` sent as
 * `X-Mail-Auth: <secret>` (or HTTP Basic, for tooling that cannot set headers).
 * Only app passwords are checked here — OAuth tokens keep going through the
 * standard `/oauth/introspect` endpoint, which Dovecot's `oauth2` passdb
 * already calls over HTTPS.
 */
final class MailAuthController
{
    public function __construct(private readonly Request $request)
    {
    }

    /**
     * Check the shared secret.
     *
     * A single long-lived secret guards every mail endpoint, so a wrong guess is
     * counted and the caller is locked out after a handful of them — the same
     * policy the other secret checks use. Dovecot always sends the right value,
     * so normal operation never touches the counter.
     */
    private function authorized(): bool
    {
        $secret = Config::str('MAIL_AUTH_SECRET');
        if ($secret === '') {
            return false;
        }
        $provided = (string) $this->request->header('X-Mail-Auth', '');
        if ($provided === '') {
            // Also accept HTTP Basic (user is ignored).
            $auth = (string) $this->request->header('Authorization', '');
            if (preg_match('/^Basic\s+(.+)$/i', trim($auth), $m)) {
                $decoded = base64_decode(trim($m[1]), true);
                if (is_string($decoded) && str_contains($decoded, ':')) {
                    [, $provided] = explode(':', $decoded, 2);
                }
            }
        }

        $failKey = 'mail_auth_fail:' . $this->request->ip();
        if (Logger::failuresLockedOut($failKey, 10, 300)) {
            Logger::audit('mail_auth_throttled', null, null, $this->request->ip(), ['route' => $this->request->path()]);
            return false;
        }

        if ($provided === '' || !hash_equals($secret, $provided)) {
            // Only the wrong guesses are counted: Dovecot sends the right secret
            // on every real request and must never throttle itself out.
            Logger::recordFailure($failKey, 10, 300);
            return false;
        }

        return true;
    }

    private function deny(): void
    {
        Response::json(['ok' => false, 'error' => 'unauthorized'], 401);
    }

    /** passdb: verify a mailbox + app password. */
    public function verify(): void
    {
        if (!$this->authorized()) {
            $this->deny();
            return;
        }
        if (!Logger::rateLimit('mail_auth:' . $this->request->ip(), 120, 60)) {
            Response::json(['ok' => false, 'error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $address = strtolower(trim($this->request->str('address')));
        $password = $this->request->str('password');

        if ($address === '' || $password === '') {
            Response::json(['ok' => false, 'error' => 'invalid_request'], 400);
            return;
        }

        if (!MailboxRepository::verifyAppPassword($address, $password)) {
            Logger::audit('mail_app_password_rejected', null, null, $this->request->ip(), ['address' => $address]);
            Response::json(['ok' => false, 'error' => 'invalid_credentials'], 401);
            return;
        }

        Response::json(array_merge(['ok' => true], MailboxRepository::authInfo($address) ?? []));
    }

    /** userdb: home / uid / gid / quota for a mailbox. */
    public function user(): void
    {
        if (!$this->authorized()) {
            $this->deny();
            return;
        }

        $address = strtolower(trim($this->request->str('address')));
        if ($address === '') {
            Response::json(['ok' => false, 'error' => 'invalid_request'], 400);
            return;
        }

        $info = MailboxRepository::authInfo($address);
        if ($info === null) {
            Response::json(['ok' => false, 'error' => 'not_found'], 404);
            return;
        }
        Response::json(array_merge(['ok' => true], $info));
    }

    /**
     * Bulk export for the `passwd-file` fallback.
     *
     * A cron job on the Dovecot host writes the result to a passwd-file:
     *   curl -fsS -H "X-Mail-Auth: $SECRET" https://id.../oauth/mail/export \
     *     | jq -r '.items[] | "\(.user):\(.password):\(.uid):\(.gid)::\(.home)"' \
     *     > /etc/dovecot/app-passwords
     */
    public function export(): void
    {
        if (!$this->authorized()) {
            $this->deny();
            return;
        }
        Response::json([
            // ISO 8601, not a database datetime: this field is read by the sync
            // tooling on the Dovecot host.
            'generated_at' => gmdate('c'),
            'items' => MailboxRepository::exportForSync(),
        ]);
    }
}
