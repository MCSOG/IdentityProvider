<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Table housekeeping.
 *
 * None of this is required for correctness — every consumer already checks its
 * own expiry. It exists because these tables only grow: an authorization code,
 * a login request, a nonce or a reset token is never read again once it has
 * expired, and a rate-limit counter is meaningless once its window has passed.
 *
 * `sweep()` runs opportunistically from the front controller (rate limited, so
 * no cron is needed); `run()` is the same work without the gate, for cron.
 * Both are safe to run concurrently: every statement is a bounded DELETE whose
 * predicate is a timestamp in the past.
 */
final class Maintenance
{
    /** Rows deleted per statement, so the first run cannot lock a whole table. */
    private const BATCH = 5000;

    /** Minimum retention for HMAC nonces: 2 * 300s skew + 60s margin. */
    private const MIN_NONCE_RETENTION = 660;

    /**
     * Opportunistic janitor. Called on every request but does work at most once
     * per MAINTENANCE_SWEEP_INTERVAL (default: hourly).
     */
    public static function sweep(): void
    {
        try {
            if (!Config::bool('MAINTENANCE_ENABLED', true)) {
                return;
            }
            if (!Logger::rateLimit('maintenance_sweep', 1, Config::int('MAINTENANCE_SWEEP_INTERVAL', 3600))) {
                return;
            }
            self::run();
        } catch (\Throwable $e) {
            Logger::file('maintenance_sweep_error', ['error' => $e->getMessage()]);
        }
    }

    /**
     * Delete everything that has expired. Safe to call from cron.
     *
     * @return array<string, int> deleted rows per table
     */
    public static function run(): array
    {
        $deleted = [];

        // HMAC nonces always retain at least MIN_NONCE_RETENTION seconds so
        // replay protection cannot be undercut by a low or 0 retention setting.
        $nonceRetention = max(Config::int('MAINTENANCE_NONCE_RETENTION', 3600), self::MIN_NONCE_RETENTION);
        $deleted['nonces'] = self::prune(
            'DELETE FROM nonces WHERE created_at < :cutoff LIMIT ' . self::BATCH,
            ['cutoff' => self::cutoff($nonceRetention)]
        );

        // Longest limiter window in the code base is one day (username change),
        // so keep two days of slack before a counter row can disappear.
        $rateLimitRetention = Config::int('MAINTENANCE_RATE_LIMIT_RETENTION', 172800);
        if ($rateLimitRetention > 0) {
            $deleted['rate_limits'] = self::prune(
                'DELETE FROM rate_limits WHERE window_start < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => self::cutoff($rateLimitRetention)]
            );
        }

        // Dead authorization codes, device grants, login codes, password-reset
        // records and external OAuth states: all are already rejected by their
        // own expiry check. Retention = 0 means "keep forever".
        $codeRetention = Config::int('MAINTENANCE_CODE_RETENTION', 86400);
        if ($codeRetention > 0) {
            $codeCutoff = self::cutoff($codeRetention);
            $deleted['oauth_codes'] = self::prune(
                'DELETE FROM oauth_codes WHERE expires_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $codeCutoff]
            );
            $deleted['login_requests'] = self::prune(
                'DELETE FROM login_requests WHERE expires_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $codeCutoff]
            );
            $deleted['device_flow'] = self::prune(
                'DELETE FROM device_flow WHERE expires_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $codeCutoff]
            );
            $deleted['password_resets'] = self::prune(
                'DELETE FROM password_resets WHERE expires_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => $codeCutoff]
            );
            $deleted['oauth_external_states'] = self::prune(
                'DELETE FROM oauth_external_states WHERE expires_at < :cutoff OR (consumed = 1 AND created_at < :cutoff) LIMIT ' . self::BATCH,
                ['cutoff' => $codeCutoff]
            );
        }

        // Contact addresses nobody ever confirmed. They are invisible to every
        // consumer (never primary, therefore never mirrored into `users.email`
        // and never part of a claim), but `user_emails.email` is unique — a stale
        // row would keep the address's real owner from adding it for good. The
        // row goes as soon as its window closes; the account page and the add /
        // bind paths recycle it on the spot as well, so this only matters for
        // accounts that are never opened again.
        // Untouched on purpose: the rows the migration created (`is_primary = 1`
        // with no window), which are the address `users.email` mirrors — repair
        // those with the SQL in MIGRATION.md 附录 A.
        $deleted['user_emails'] = self::prune(
            'DELETE FROM user_emails
                WHERE verified = 0 AND is_primary = 0
                  AND verify_expires_at IS NOT NULL
                  AND verify_expires_at < :cutoff LIMIT ' . self::BATCH,
            ['cutoff' => self::cutoff(0)]
        );

        // Tokens are deliberately kept: an expired access token still answers
        // /oauth/introspect with active=false, and the application list on the
        // account page is built from them. Set a retention only if you must.
        $tokenRetention = Config::int('MAINTENANCE_TOKEN_RETENTION', 0);
        if ($tokenRetention > 0) {
            $cutoff = self::cutoff($tokenRetention);
            $deleted['oauth_access_tokens'] = self::prune(
                'DELETE FROM oauth_access_tokens WHERE expires_at < :cutoff AND revoked = 1 LIMIT ' . self::BATCH,
                ['cutoff' => $cutoff]
            );
            $deleted['oauth_refresh_tokens'] = self::prune(
                'DELETE FROM oauth_refresh_tokens WHERE expires_at < :cutoff AND revoked = 1 LIMIT ' . self::BATCH,
                ['cutoff' => $cutoff]
            );
        }

        // Audit history is kept forever unless an operator asks for a cutoff.
        $auditRetention = Config::int('AUDIT_LOG_RETENTION', 0);
        if ($auditRetention > 0) {
            $deleted['audit_logs'] = self::prune(
                'DELETE FROM audit_logs WHERE created_at < :cutoff LIMIT ' . self::BATCH,
                ['cutoff' => self::cutoff($auditRetention)]
            );
        }

        return $deleted;
    }

    private static function prune(string $sql, array $params): int
    {
        return Database::execute($sql, $params);
    }

    private static function cutoff(int $seconds): string
    {
        return Clock::at(time() - max(0, $seconds));
    }
}
