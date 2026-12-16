<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Hmac;
use Mcsog\Idp\Support\Http;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\UrlPolicy;

/**
 * Back-channel single logout (logout callbacks).
 *
 * On a global logout every grant/token for the user is revoked and a signed
 * notification is POSTed to each authorized client's `logout_callback_url`,
 * matching the legacy contract:
 *
 *   body      : {event:"logout", client_id, user_id, sid, iat}
 *   headers   : X-OAuth-Timestamp / X-OAuth-Nonce / X-OAuth-Signature
 *   signature : hex(HMAC-SHA256(timestamp + "." + nonce + "." + rawBody, client_secret))
 */
final class LogoutNotifier
{
    /** @return array{event_id: int, sid: string, sent: int, failed: int, skipped: int} */
    public static function globalLogout(int $userId, bool $includeOffline = false): array
    {
        Database::execute('UPDATE oauth_authorizations SET revoked = 1 WHERE user_id = :u', [':u' => $userId]);
        Database::execute('DELETE FROM oauth_codes WHERE user_id = :u AND used = 0', [':u' => $userId]);
        if ($includeOffline) {
            Database::execute('UPDATE oauth_access_tokens SET revoked = 1 WHERE user_id = :u', [':u' => $userId]);
            Database::execute('UPDATE oauth_refresh_tokens SET revoked = 1 WHERE user_id = :u', [':u' => $userId]);
        } else {
            Database::execute('UPDATE oauth_access_tokens SET revoked = 1 WHERE user_id = :u', [':u' => $userId]);
            Database::execute('UPDATE oauth_refresh_tokens SET revoked = 1 WHERE user_id = :u AND offline = 0', [':u' => $userId]);
        }
        SessionManager::revokeAllForUser($userId, null, false);

        return self::notify($userId, null, 'global_logout');
    }

    /**
     * End the tokens that a single IdP session produced.
     *
     * Called on logout, on session revocation from the user center and when a
     * session expires, so a relying party can never keep a usable token after
     * the IdP session behind it is gone.
     *
     * Only clients that actually held tokens for this session are notified —
     * clients without a `logout_callback_url` are simply skipped.
     *
     * @return array{tokens: int, events: int, clients: list<string>}
     */
    public static function revokeSession(int $sessionId, int $userId, string $reason = 'logout'): array
    {
        if ($sessionId <= 0) {
            return ['tokens' => 0, 'events' => 0, 'clients' => []];
        }

        $affected = [];
        foreach (Database::all(
            'SELECT DISTINCT client_id FROM oauth_access_tokens WHERE session_id = :s',
            [':s' => $sessionId]
        ) as $row) {
            $affected[(string) $row['client_id']] = true;
        }
        // Offline (offline_access) refresh tokens intentionally survive logout.
        foreach (Database::all(
            'SELECT DISTINCT client_id FROM oauth_refresh_tokens WHERE session_id = :s AND offline = 0',
            [':s' => $sessionId]
        ) as $row) {
            $affected[(string) $row['client_id']] = true;
        }

        $tokens = Database::execute('UPDATE oauth_access_tokens SET revoked = 1 WHERE session_id = :s', [':s' => $sessionId]);
        $tokens += Database::execute(
            'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE session_id = :s AND offline = 0',
            [':s' => $sessionId]
        );

        $events = 0;
        foreach (array_keys($affected) as $clientId) {
            self::notify($userId, $clientId, $reason);
            $events++;
        }

        return ['tokens' => $tokens, 'events' => $events, 'clients' => array_keys($affected)];
    }

    /**
     * End every IdP session of a user (except optionally the current one) and
     * revoke + announce the tokens those sessions produced.
     *
     * @return array{tokens: int, events: int, sessions: int}
     */
    public static function endAllSessions(int $userId, string $reason = 'logout', ?int $exceptSessionId = null): array
    {
        $tokens = 0;
        $events = 0;
        $count = 0;
        foreach (Database::all('SELECT id FROM sessions WHERE user_id = :u', [':u' => $userId]) as $row) {
            $sessionId = (int) $row['id'];
            if ($exceptSessionId !== null && $sessionId === $exceptSessionId) {
                continue;
            }
            $result = self::revokeSession($sessionId, $userId, $reason);
            $tokens += $result['tokens'];
            $events += $result['events'];
            $count++;
        }
        SessionManager::revokeAllForUser($userId, $exceptSessionId, false);

        return ['tokens' => $tokens, 'events' => $events, 'sessions' => $count];
    }

    /**
     * POST the signed logout notification.
     *
     * @param string|null $clientId restrict the notification to one client
     * @return array{event_id: int, sid: string, sent: int, failed: int, skipped: int}
     */
    public static function notify(int $userId, ?string $clientId = null, string $reason = 'logout'): array
    {
        $sid = 'logout_' . Crypto::token(16);
        $eventId = Database::insert('oauth_logout_events', [
            'user_id' => $userId,
            'sid' => $sid,
            'created_at' => Clock::now(),
        ]);

        // A client is notified when it has a callback URL and either a grant or
        // a token for this user. Clients that did not implement the callback are
        // simply absent from the result set — no error, no retry.
        $params = [':g' => $userId, ':a' => $userId, ':r' => $userId];
        $filter = '';
        if ($clientId !== null && $clientId !== '') {
            $filter = ' AND c.client_id = :cid';
            $params[':cid'] = $clientId;
        }

        $clients = Database::all(
            'SELECT DISTINCT c.client_id, c.client_secret_enc, c.logout_callback_url
             FROM clients c
             WHERE c.logout_callback_url IS NOT NULL
               AND c.logout_callback_url <> ""
               AND c.approved = 1
               AND (
                    c.client_id IN (SELECT a.client_id FROM oauth_authorizations a WHERE a.user_id = :g)
                 OR c.client_id IN (SELECT t.client_id FROM oauth_access_tokens t WHERE t.user_id = :a)
                 OR c.client_id IN (SELECT r.client_id FROM oauth_refresh_tokens r WHERE r.user_id = :r)
               )' . $filter,
            $params
        );

        $sent = 0;
        $failed = 0;
        $skipped = 0;

        foreach ($clients as $client) {
            $notifyClientId = (string) $client['client_id'];
            $url = (string) $client['logout_callback_url'];
            $secret = ClientRepository::plaintextSecret($client);
            $code = null;
            $error = null;

            if ($secret === '') {
                $status = 'skipped';
                $error = 'client_secret_unavailable';
                $skipped++;
            } else {
                $httpOptions = [];
                if (Config::bool('ALLOW_PRIVATE_CALLBACKS', false)) {
                    $callbackAllowed = UrlPolicy::isAllowedCallback($url);
                } else {
                    $target = UrlPolicy::resolveCallbackTarget($url);
                    $callbackAllowed = $target !== null;
                    if ($target !== null) {
                        $httpOptions['resolve'] = $target;
                    }
                }

                if (!$callbackAllowed) {
                    // Defence in depth: rows written before the URL policy existed
                    // (or by another code path) must not turn this into an SSRF.
                    $status = 'skipped';
                    $error = 'callback_url_not_allowed';
                    $skipped++;
                    Logger::audit('logout_callback_blocked', (string) $userId, $notifyClientId, Logger::clientIp(), [
                        'url' => $url,
                    ]);
                } else {
                    $payload = [
                        'event' => 'logout',
                        'client_id' => $notifyClientId,
                        'user_id' => (string) $userId,
                        'sid' => $sid,
                        'reason' => $reason,
                        'iat' => time(),
                    ];
                    $raw = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

                    // Same signature scheme the legacy integrations use, and the
                    // same code that verifies it — see Support\Hmac.
                    $result = Http::postBody($url, $raw, array_merge(
                        ['Content-Type: application/json'],
                        Hmac::sign($raw, $secret, 'OAuth')
                    ), 5, $httpOptions);

                    $code = $result['status'] === null ? null : (int) $result['status'];
                    $error = $result['error'] === null ? null : (string) $result['error'];

                    if (($result['ok'] ?? false) === true) {
                        $status = 'success';
                        $sent++;
                    } else {
                        $status = 'failed';
                        $failed++;
                    }
                }
            }

            Database::insert('oauth_logout_notifications', [
                'logout_event_id' => $eventId,
                'client_id' => $notifyClientId,
                'logout_callback_url' => $url,
                'status' => $status,
                'response_code' => $code,
                'error_message' => $error,
                'created_at' => Clock::now(),
                'updated_at' => Clock::now(),
            ]);
        }

        Logger::audit('logout_callbacks_dispatched', (string) $userId, $clientId, Logger::clientIp(), [
            'event_id' => $eventId,
            'reason' => $reason,
            'sent' => $sent,
            'failed' => $failed,
            'skipped' => $skipped,
        ]);

        return ['event_id' => $eventId, 'sid' => $sid, 'sent' => $sent, 'failed' => $failed, 'skipped' => $skipped];
    }
}
