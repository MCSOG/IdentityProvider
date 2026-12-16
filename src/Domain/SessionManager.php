<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\Roles;
use Mcsog\Idp\Http\Response;

/**
 * Database-backed identity session.
 *
 * A single long-lived cookie ("mcsog_idp_session") carries the PHP session id;
 * the authenticated user is stored server-side in `sessions`, which lets us:
 *   - keep the user logged in across the whole IdP (fixes re-login bugs),
 *   - list and revoke active sessions from the user center,
 *   - honour a shared cookie domain for single sign-on across subdomains.
 */
final class SessionManager
{
    private static bool $started = false;
    /** @var array<string, mixed>|null */
    private static ?array $cachedUser = null;
    private static bool $resolved = false;

    public static function start(): void
    {
        if (self::$started) {
            return;
        }
        self::$started = true;

        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $ttl = self::slidingTtl();

        session_name(Config::str('SESSION_NAME', 'mcsog_idp_session'));
        session_set_cookie_params([
            'lifetime' => $ttl,
            'path' => '/',
            'domain' => Config::str('SESSION_COOKIE_DOMAIN', ''),
            'secure' => self::cookieSecure(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.gc_maxlifetime', (string) $ttl);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_start();
    }

    /**
     * Should the session cookie be marked `Secure`?
     *
     * `Response::isSecure()` only sees `X-Forwarded-Proto` when TRUST_PROXY is
     * enabled, so a deployment that terminates TLS in front of PHP would
     * otherwise issue a long-lived session cookie without the flag. The configured
     * public URL is a reliable fallback, and `SESSION_COOKIE_SECURE` overrides
     * both for local http development.
     */
    private static function cookieSecure(): bool
    {
        $explicit = Config::get('SESSION_COOKIE_SECURE', null);
        if ($explicit !== null && $explicit !== '') {
            return Config::bool('SESSION_COOKIE_SECURE', false);
        }
        if (Response::isSecure()) {
            return true;
        }
        return str_starts_with(strtolower(Config::str('APP_URL', '')), 'https://');
    }

    /** Absolute session lifetime; sliding renewal never outlives it. */
    private static function absoluteTtl(): int
    {
        return Config::int('SESSION_ABSOLUTE_TTL', 7776000); // 90 days; 0 = no ceiling
    }

    /**
     * The sliding (idle) session lifetime, never longer than the hard ceiling.
     *
     * A sliding window that is longer than `SESSION_ABSOLUTE_TTL` could never be
     * reached: the ceiling decides every time, and the cookie would outlive the
     * session it points at. So the ceiling is the upper bound of this value.
     */
    private static function slidingTtl(): int
    {
        $ttl = Config::int('SESSION_TTL', 2592000);
        $absolute = self::absoluteTtl();
        return $absolute > 0 ? min($ttl, $absolute) : $ttl;
    }

    public static function login(int $userId): void
    {
        self::start();

        // End any existing DB session tied to this browser before issuing a
        // new one so re-login does not leave orphaned live sessions behind.
        $oldSessionId = (int) ($_SESSION['session_id'] ?? 0);
        if ($oldSessionId > 0) {
            $oldRow = Database::one('SELECT user_id FROM sessions WHERE id = :id', [':id' => $oldSessionId]);
            $oldUserId = $oldRow !== null ? (int) $oldRow['user_id'] : (int) ($_SESSION['user_id'] ?? 0);
            $deleted = Database::delete('sessions', ['id' => $oldSessionId]);
            if ($deleted > 0 && $oldUserId > 0) {
                LogoutNotifier::revokeSession($oldSessionId, $oldUserId, 'relogin');
            }
        }

        $token = Crypto::token(32);
        $ttl = self::slidingTtl();

        $sessionId = Database::insert('sessions', [
            'token_hash' => Crypto::hash($token),
            'user_id' => $userId,
            'ip' => Logger::clientIp(),
            'user_agent' => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255),
            'expires_at' => Clock::at(time() + $ttl),
            'created_at' => Clock::now(),
            'last_seen_at' => Clock::now(),
        ]);

        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['session_id'] = $sessionId;
        $_SESSION['auth_token'] = $token;
        self::$cachedUser = null;
        self::$resolved = false;

        Database::update('users', ['last_login_at' => Clock::now()], ['id' => $userId]);
        Logger::audit('user_login', (string) $userId, null, Logger::clientIp());
    }

    /** @return array<string, mixed>|null */
    public static function user(): ?array
    {
        self::start();
        if (self::$resolved) {
            return self::$cachedUser;
        }
        self::$resolved = true;

        $userId = (int) ($_SESSION['user_id'] ?? 0);
        if ($userId <= 0) {
            return self::$cachedUser = null;
        }

        $user = Database::one('SELECT * FROM users WHERE id = :id AND status = :status', [
            ':id' => $userId,
            ':status' => 'active',
        ]);
        if ($user === null) {
            self::destroySessionRow();
            return self::$cachedUser = null;
        }

        // Validate the DB session row (revocation / expiry).
        $sessionId = (int) ($_SESSION['session_id'] ?? 0);
        if ($sessionId > 0) {
            $row = Database::one(
                'SELECT id, created_at, expires_at, token_hash FROM sessions WHERE id = :id AND user_id = :uid',
                [':id' => $sessionId, ':uid' => $userId]
            );
            if ($row === null || Clock::ts((string) $row['expires_at']) < time()) {
                self::destroySessionRow();
                return self::$cachedUser = null;
            }

            // Bind the PHP session to the row it belongs to: without this check
            // any session id + a stale `user_id` would be accepted.
            $token = (string) ($_SESSION['auth_token'] ?? '');
            if ($token === '' || !hash_equals((string) $row['token_hash'], Crypto::hash($token))) {
                self::destroySessionRow();
                return self::$cachedUser = null;
            }

            // Absolute lifetime: sliding renewal must never extend a session
            // forever.
            $absolute = self::absoluteTtl();
            $created = Clock::ts((string) $row['created_at']);
            if ($absolute > 0 && $created > 0 && $created + $absolute < time()) {
                self::destroySessionRow();
                Logger::audit('session_absolute_expiry', (string) $userId, null, null, ['session_id' => $sessionId]);
                return self::$cachedUser = null;
            }

            // Sliding window refresh (cheap; only touches when older than 1h),
            // clamped to the absolute deadline.
            $expiresAt = time() + self::slidingTtl();
            if ($absolute > 0 && $created > 0) {
                $expiresAt = min($expiresAt, $created + $absolute);
            }
            $updated = Database::execute(
                'UPDATE sessions SET last_seen_at = :now, expires_at = :exp WHERE id = :id AND last_seen_at < :threshold',
                [
                    ':now' => Clock::now(),
                    ':exp' => Clock::at($expiresAt),
                    ':id' => $sessionId,
                    ':threshold' => Clock::at(time() - 3600),
                ]
            );
            if ($updated > 0 && ini_get('session.use_cookies') && !headers_sent()) {
                $params = session_get_cookie_params();
                setcookie(session_name(), session_id(), [
                    'expires' => $expiresAt,
                    'path' => $params['path'],
                    'domain' => $params['domain'],
                    'secure' => (bool) $params['secure'],
                    'httponly' => (bool) $params['httponly'],
                    'samesite' => $params['samesite'] !== '' ? $params['samesite'] : 'Lax',
                ]);
            }
        }

        return self::$cachedUser = $user;
    }

    public static function id(): ?int
    {
        $user = self::user();
        return $user === null ? null : (int) $user['id'];
    }

    public static function check(): bool
    {
        return self::user() !== null;
    }

    public static function isAdmin(): bool
    {
        $user = self::user();
        return $user !== null && Roles::isAdmin($user['role'] ?? null);
    }

    /** Id of the DB row backing the current browser session (null when signed out). */
    public static function currentSessionId(): ?int
    {
        self::start();
        $id = (int) ($_SESSION['session_id'] ?? 0);
        return $id > 0 ? $id : null;
    }

    /**
     * When the current browser session authenticated.
     *
     * This is the OIDC `auth_time` claim: the moment the user actually proved
     * their identity, not the moment a token was minted. Null when signed out.
     */
    public static function currentAuthTime(): ?int
    {
        if (self::user() === null) {
            return null;
        }
        return self::authTimeFor(self::currentSessionId());
    }

    /**
     * Authentication time behind a stored session, used when tokens are issued
     * outside the request that authenticated (authorization code exchange).
     * Falls back to the current session (only when it belongs to `$expectedUserId`
     * if given), then to null.
     */
    public static function authTimeFor(?int $sessionId, ?int $expectedUserId = null): ?int
    {
        if ($sessionId !== null && $sessionId > 0) {
            $row = Database::one('SELECT user_id, created_at FROM sessions WHERE id = :id', [':id' => $sessionId]);
            if ($row !== null && ($expectedUserId === null || (int) $row['user_id'] === $expectedUserId)) {
                $ts = Clock::ts((string) $row['created_at']);
                if ($ts > 0) {
                    return $ts;
                }
            }
        }
        $current = self::currentSessionId();
        if ($current !== null && $current !== $sessionId) {
            $row = Database::one('SELECT user_id, created_at FROM sessions WHERE id = :id', [':id' => $current]);
            if ($row !== null && ($expectedUserId === null || (int) $row['user_id'] === $expectedUserId)) {
                $ts = Clock::ts((string) $row['created_at']);
                if ($ts > 0) {
                    return $ts;
                }
            }
        }
        return null;
    }

    /**
     * Is this database session still usable?
     *
     * Used to keep tokens from outliving the IdP session: an access token
     * issued by a session stops being valid as soon as that session ends.
     */
    public static function isLive(int $sessionId): bool
    {
        if ($sessionId <= 0) {
            return false;
        }
        $row = Database::one(
            'SELECT s.expires_at, u.status
             FROM sessions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.id = :id',
            ['id' => $sessionId]
        );
        if ($row === null) {
            return false;
        }
        return (string) $row['status'] === 'active' && Clock::ts((string) $row['expires_at']) >= time();
    }

    /**
     * End every session that has passed its expiry: revoke the tokens those
     * sessions produced and notify the relying parties that can receive it.
     *
     * @return array{sessions:int,tokens:int,events:int}
     */
    public static function expireStale(int $limit = 100): array
    {
        $rows = Database::all(
            'SELECT id, user_id FROM sessions WHERE expires_at < :now ORDER BY expires_at ASC LIMIT ' . max(1, $limit),
            ['now' => Clock::now()]
        );

        $tokens = 0;
        $events = 0;
        // Only when tokens are explicitly bound to sessions do we also revoke
        // and announce them; otherwise this is pure housekeeping.
        $bound = Config::bool('SESSION_BOUND_TOKENS', false);
        foreach ($rows as $row) {
            $sessionId = (int) $row['id'];
            $userId = (int) $row['user_id'];
            Database::delete('sessions', ['id' => $sessionId]);
            if ($bound && $userId > 0) {
                $result = LogoutNotifier::revokeSession($sessionId, $userId, 'session_expired');
                $tokens += $result['tokens'];
                $events += $result['events'];
            }
        }

        return ['sessions' => count($rows), 'tokens' => $tokens, 'events' => $events];
    }

    /**
     * Opportunistic janitor: runs at most once every few minutes so no cron is
     * required, but a cron entry can call expireStale() directly.
     */
    public static function sweep(): void
    {
        try {
            if (!Logger::rateLimit('session_sweep', 1, Config::int('SESSION_SWEEP_INTERVAL', 300))) {
                return;
            }
            self::expireStale();
        } catch (\Throwable $e) {
            Logger::file('session_sweep_error', ['error' => $e->getMessage()]);
        }
    }

    public static function logout(): void
    {
        self::start();
        $sessionId = (int) ($_SESSION['session_id'] ?? 0);
        $userId = (int) ($_SESSION['user_id'] ?? 0);
        if ($sessionId > 0 && $userId <= 0) {
            $row = Database::one('SELECT user_id FROM sessions WHERE id = :id', [':id' => $sessionId]);
            $userId = $row !== null ? (int) $row['user_id'] : 0;
        }
        $deleted = self::destroySessionRow();
        if ($deleted && $sessionId > 0 && $userId > 0) {
            LogoutNotifier::revokeSession($sessionId, $userId, 'logout');
        }
        $_SESSION = [];
        if (ini_get('session.use_cookies') && !headers_sent()) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires' => time() - 42000,
                'path' => $params['path'],
                'domain' => $params['domain'],
                'secure' => (bool) $params['secure'],
                'httponly' => true,
                'samesite' => $params['samesite'] !== '' ? $params['samesite'] : 'Lax',
            ]);
        }
        session_destroy();
        self::$cachedUser = null;
        self::$resolved = true;
    }

    private static function destroySessionRow(): bool
    {
        $sessionId = (int) ($_SESSION['session_id'] ?? 0);
        $deleted = false;
        if ($sessionId > 0) {
            $deleted = Database::delete('sessions', ['id' => $sessionId]) > 0;
            if ($deleted) {
                Logger::audit('session_revoked', null, null, null, ['session_id' => $sessionId]);
            }
        }
        unset($_SESSION['user_id'], $_SESSION['session_id'], $_SESSION['auth_token']);
        return $deleted;
    }

    /** Revoke every session for a user (used on password change / global logout). */
    public static function revokeAllForUser(int $userId, ?int $exceptSessionId = null, bool $notify = true): void
    {
        $sessions = Database::all('SELECT id FROM sessions WHERE user_id = :uid', [':uid' => $userId]);
        foreach ($sessions as $row) {
            $id = (int) $row['id'];
            if ($exceptSessionId !== null && $id === $exceptSessionId) {
                continue;
            }
            $deleted = Database::delete('sessions', ['id' => $id]);
            if ($notify && $deleted > 0) {
                LogoutNotifier::revokeSession($id, $userId, 'session_revoked');
            }
        }
    }

    /** @return list<array<string, mixed>> */
    public static function activeSessions(int $userId, ?int $currentId = null): array
    {
        $rows = Database::all(
            'SELECT id, ip, user_agent, created_at, last_seen_at, expires_at
             FROM sessions WHERE user_id = :uid AND expires_at > :now ORDER BY last_seen_at DESC',
            [':uid' => $userId, ':now' => Clock::now()]
        );
        foreach ($rows as &$row) {
            $row['current'] = $currentId !== null && (int) $row['id'] === $currentId;
        }
        return $rows;
    }
}
