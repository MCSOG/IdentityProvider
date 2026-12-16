<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

final class Logger
{
    /** @param array<string, mixed>|null $details */
    public static function audit(
        string $eventType,
        ?string $actor = null,
        ?string $clientId = null,
        ?string $ip = null,
        ?array $details = null
    ): void {
        try {
            Database::insert('audit_logs', [
                'event_type' => $eventType,
                'actor' => $actor,
                'client_id' => $clientId,
                'ip' => $ip ?? self::clientIp(),
                'details' => $details === null ? null : json_encode($details, JSON_UNESCAPED_UNICODE),
                // Not left to the column default: the console shows this time.
                'created_at' => Clock::now(),
            ]);
        } catch (\Throwable $e) {
            self::file('audit_failure', ['event' => $eventType, 'error' => $e->getMessage()]);
        }
    }

    /** @param array<string, mixed> $context */
    public static function file(string $channel, array $context): void
    {
        $dir = (string) Config::get('LOG_DIR', IDP_ROOT . '/storage/logs');
        $dir = rtrim($dir, '/\\');
        if ($dir === '' || (!is_dir($dir) && !@mkdir($dir, 0775, true)) || !is_writable($dir)) {
            return;
        }
        $channel = preg_replace('/[^a-z0-9_.-]+/i', '_', $channel) ?: 'app';
        $rawUri = $_SERVER['REQUEST_URI'] ?? null;
        $safeUri = is_string($rawUri) ? (parse_url($rawUri, PHP_URL_PATH) ?: '/') : null;
        $entry = [
            'ts' => gmdate('c'),
            'channel' => $channel,
            'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? null,
            'method' => $_SERVER['REQUEST_METHOD'] ?? null,
            'uri' => $safeUri,
            'ip' => self::clientIp(),
            'context' => $context,
        ];
        $file = $dir . '/' . $channel . '-' . gmdate('Y-m-d') . '.log';
        @file_put_contents(
            $file,
            json_encode($entry, JSON_UNESCAPED_UNICODE) . PHP_EOL,
            FILE_APPEND | LOCK_EX
        );
        // Audit context can carry addresses and other account data, so the file
        // is not left readable by every local user.
        @chmod($file, 0600);
    }

    /**
     * Fixed-window rate limiter.
     *
     * @param bool $failClosed When true (default), DB errors fail closed (return false)
     *                         instead of silently bypassing rate limits.
     * @return bool true when the request is still within the limit
     */
    public static function rateLimit(string $key, int $limit, int $windowSeconds = 60, bool $failClosed = true): bool
    {
        if ($limit <= 0) {
            return true;
        }
        $windowStart = (int) floor(time() / $windowSeconds) * $windowSeconds;
        try {
            Database::execute(
                'INSERT INTO rate_limits (key_name, window_start, count) VALUES (:k, :w, 1)
                 ON DUPLICATE KEY UPDATE
                    count = IF(window_start = VALUES(window_start), count + 1, 1),
                    window_start = VALUES(window_start)',
                [':k' => $key, ':w' => Clock::at($windowStart)]
            );
            $row = Database::one('SELECT count FROM rate_limits WHERE key_name = :k', [':k' => $key]);
            $count = (int) ($row['count'] ?? 1);
            return $count <= $limit;
        } catch (\Throwable $e) {
            self::file('rate_limit_error', ['key' => $key, 'error' => $e->getMessage()]);
            return !$failClosed;
        }
    }

    /**
     * Has this key used up its budget of wrong secrets / bad credentials?
     *
     * Companion to `recordFailure()`, and the reason a *failure* counter is not
     * just `rateLimit()`: that one counts every request, so a caller who keeps
     * presenting the right value — Dovecot authenticating a mailbox, a user
     * signing in — would lock itself out. A stale window never locks anyone out.
     */
    public static function failuresLockedOut(string $key, int $limit, int $windowSeconds = 300): bool
    {
        $row = Database::one('SELECT count, window_start FROM rate_limits WHERE key_name = :k', [':k' => $key]);
        if ($row === null) {
            return false;
        }
        $windowStart = strtotime((string) $row['window_start'] . ' UTC');
        if ($windowStart === false || $windowStart + $windowSeconds <= time()) {
            return false;
        }
        return (int) $row['count'] >= $limit;
    }

    /** Record one wrong secret / bad credential against `failuresLockedOut()`. */
    public static function recordFailure(string $key, int $limit = 10, int $windowSeconds = 300): void
    {
        self::rateLimit($key, $limit, $windowSeconds);
    }

    public static function clientIp(): ?string
    {
        $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? null;
        if (Config::bool('TRUST_PROXY', false) && self::isTrustedProxy(is_string($remoteAddr) ? $remoteAddr : null)) {
            foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP'] as $header) {
                if (empty($_SERVER[$header])) {
                    continue;
                }
                // Only a syntactically valid address is accepted: a junk value
                // would otherwise land in the audit log and become a fresh
                // rate-limit bucket per request.
                $candidate = trim(explode(',', (string) $_SERVER[$header])[0]);
                if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
                    return $candidate;
                }
            }
        }
        return is_string($remoteAddr) ? $remoteAddr : null;
    }

    private static function isTrustedProxy(?string $remoteAddr): bool
    {
        if ($remoteAddr === null || filter_var($remoteAddr, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $configured = trim(Config::str('TRUSTED_PROXIES', ''));
        if ($configured !== '') {
            $remoteBin = @inet_pton($remoteAddr);
            if ($remoteBin === false) {
                return false;
            }
            foreach (explode(',', $configured) as $entry) {
                $entry = trim($entry);
                if ($entry === '') {
                    continue;
                }
                if (str_contains($entry, '/')) {
                    if (self::ipInCidr($remoteAddr, $entry)) {
                        return true;
                    }
                } else {
                    $entryBin = @inet_pton($entry);
                    if ($entryBin !== false && $entryBin === $remoteBin) {
                        return true;
                    }
                }
            }
            return false;
        }

        // When TRUSTED_PROXIES is empty, only trust proxy headers from loopback
        // or private network peers rather than arbitrary public internet hosts.
        foreach (['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'] as $cidr) {
            if (self::ipInCidr($remoteAddr, $cidr)) {
                return true;
            }
        }
        return false;
    }

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return false;
        }
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($parts[0]);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $prefix = (int) $parts[1];
        $maxBits = strlen($ipBin) * 8;
        if ($prefix < 0 || $prefix > $maxBits) {
            return false;
        }
        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}
