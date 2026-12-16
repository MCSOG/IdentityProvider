<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;

/**
 * Stores user -> client consent grants (which scopes a user approved).
 * Backed by the legacy-compatible `oauth_authorizations` table.
 *
 * A grant is not permanent:
 *
 *   - it ages out when the user has not used the application for CONSENT_TTL
 *     seconds (`grantedScopes()` withdraws it and the next authorization asks
 *     again);
 *   - changing the client's allowed scopes withdraws every grant for that
 *     client immediately (`invalidateForScopeChange()`), because the user
 *     agreed to a scope set that no longer exists.
 */
final class ConsentRepository
{
    /**
     * Scopes this user has granted this client, or [] when there is no live grant.
     *
     * An expired grant is marked revoked, so the account page stops listing the
     * application and the next authorization request shows the consent screen
     * again (with `prompt=none` that request fails with `consent_required`,
     * which is what a client is supposed to see).
     *
     * @return list<string>
     */
    public static function grantedScopes(int $userId, string $clientId): array
    {
        $row = Database::one(
            'SELECT id, scope, last_used_at FROM oauth_authorizations
              WHERE user_id = :uid AND client_id = :cid AND revoked = 0',
            [':uid' => $userId, ':cid' => $clientId]
        );
        if ($row === null) {
            return [];
        }

        $ttl = Config::int('CONSENT_TTL', 0);
        if ($ttl > 0 && Clock::ts((string) $row['last_used_at']) < time() - $ttl) {
            Database::update('oauth_authorizations', ['revoked' => 1], ['id' => (int) $row['id']]);
            Logger::audit('consent_expired', (string) $userId, $clientId, Logger::clientIp());
            return [];
        }

        return Scope::decode($row['scope'] ?? null);
    }

    /** The grant was just used to sign the user in: keep it fresh. */
    public static function touch(int $userId, string $clientId): void
    {
        Database::update(
            'oauth_authorizations',
            ['last_used_at' => Clock::now()],
            ['user_id' => $userId, 'client_id' => $clientId, 'revoked' => 0]
        );
    }

    /**
     * True when every requested scope is already covered by an existing grant.
     *
     * @param list<string> $requested
     * @param list<string> $granted
     */
    public static function covers(array $requested, array $granted): bool
    {
        foreach ($requested as $scope) {
            if ($scope === 'openid') {
                continue;
            }
            if (!in_array($scope, $granted, true)) {
                return false;
            }
        }
        return true;
    }

    /** @param list<string> $scopes */
    public static function record(int $userId, string $clientId, array $scopes): void
    {
        Database::transaction(static function () use ($userId, $clientId, $scopes): void {
            $rows = Database::all(
                'SELECT id, scope FROM oauth_authorizations
                  WHERE user_id = :uid AND client_id = :cid AND revoked = 0
                  ORDER BY id DESC FOR UPDATE',
                [':uid' => $userId, ':cid' => $clientId]
            );

            $now = Clock::now();
            if ($rows !== []) {
                $latest = $rows[0];
                $current = Scope::decode($latest['scope'] ?? null);
                $merged = array_values(array_unique(array_merge($current, $scopes)));
                Database::update('oauth_authorizations', [
                    'scope' => json_encode($merged),
                    'last_used_at' => $now,
                ], ['id' => (int) $latest['id']]);

                // Revoke any accidental duplicate active rows.
                if (count($rows) > 1) {
                    $dupIds = [];
                    for ($i = 1, $n = count($rows); $i < $n; $i++) {
                        $dupIds[] = (int) $rows[$i]['id'];
                    }
                    Database::execute(
                        'UPDATE oauth_authorizations SET revoked = 1 WHERE id IN (' . implode(',', $dupIds) . ')'
                    );
                }
                return;
            }

            Database::insert('oauth_authorizations', [
                'client_id' => $clientId,
                'user_id' => $userId,
                'scope' => json_encode(array_values(array_unique($scopes))),
                'created_at' => $now,
                'last_used_at' => $now,
                'revoked' => 0,
            ]);
        });
    }

    /**
     * A client's allowed scopes changed.
     *
     * Every grant for that client is withdrawn, so the next authorization shows
     * the consent screen again — the user agreed to a set of scopes that no
     * longer exists. Anything that could still hand out the old scope set is
     * dealt with in the same breath: unused authorization codes, pending device
     * authorizations, and tokens that carry a scope the client may no longer
     * request (a withdrawn `email` must stop now, not up to a refresh-token
     * lifetime later). Tokens that stay inside the new allowance keep working.
     *
     * @param list<string> $allowedScopes the client's new scope list
     * @return int how many tokens were revoked
     */
    public static function invalidateForScopeChange(string $clientId, array $allowedScopes): int
    {
        return (int) Database::transaction(static function () use ($clientId, $allowedScopes): int {
            Database::execute(
                'UPDATE oauth_authorizations SET revoked = 1 WHERE client_id = :c',
                [':c' => $clientId]
            );

            // Grants that are still in flight carry the old scope set too, so they
            // must not be able to mint a token with it: drop unused codes and close
            // pending device authorizations.
            Database::execute('DELETE FROM oauth_codes WHERE client_id = :c AND used = 0', [':c' => $clientId]);
            Database::execute(
                "UPDATE device_flow SET status = 'expired' WHERE client_id = :c AND status IN ('pending', 'authorized')",
                [':c' => $clientId]
            );

            $revoked = 0;
            foreach (['oauth_access_tokens', 'oauth_refresh_tokens'] as $table) {
                // Page by id: a token that is still within the new allowance stays
                // in the result set, so it cannot be skipped by a plain LIMIT.
                $lastId = 0;
                while (true) {
                    $rows = Database::all(
                        "SELECT id, scope FROM {$table}
                          WHERE client_id = :c AND revoked = 0 AND id > :after
                          ORDER BY id ASC LIMIT 500",
                        [':c' => $clientId, ':after' => $lastId]
                    );
                    if ($rows === []) {
                        break;
                    }
                    $doomed = [];
                    foreach ($rows as $row) {
                        $lastId = (int) $row['id'];
                        if (array_diff(Scope::decode($row['scope'] ?? null), $allowedScopes) !== []) {
                            $doomed[] = $lastId;
                        }
                    }
                    if ($doomed !== []) {
                        Database::execute(
                            "UPDATE {$table} SET revoked = 1 WHERE id IN (" . implode(',', $doomed) . ')'
                        );
                        $revoked += count($doomed);
                    }
                }
            }

            return $revoked;
        });
    }

    /**
     * Withdraw an application's access for one user.
     *
     * Ending a grant is not just the consent row: the tokens that grant produced
     * must stop working immediately, otherwise "remove this application" would
     * leave a live access token behind.
     */
    public static function revokeGrant(int $userId, string $clientId): void
    {
        Database::transaction(static function () use ($userId, $clientId): void {
            self::revoke($userId, $clientId);
            Database::execute(
                'DELETE FROM oauth_codes WHERE client_id = :c AND user_id = :u AND used = 0',
                [':c' => $clientId, ':u' => $userId]
            );
            Database::execute(
                'UPDATE oauth_access_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u',
                [':c' => $clientId, ':u' => $userId]
            );
            Database::execute(
                'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE client_id = :c AND user_id = :u',
                [':c' => $clientId, ':u' => $userId]
            );
        });
    }

    private static function revoke(int $userId, string $clientId): void
    {
        Database::execute(
            'UPDATE oauth_authorizations SET revoked = 1 WHERE user_id = :uid AND client_id = :cid',
            [':uid' => $userId, ':cid' => $clientId]
        );
    }

    /**
     * The account page's "authorized applications" list.
     *
     * Grants that have aged out (CONSENT_TTL) are left out: they will not sign
     * anyone in without asking again, so listing them as authorized would lie.
     * They are marked revoked the next time someone tries to use them.
     *
     * @return list<array<string, mixed>>
     */
    public static function listForUser(int $userId): array
    {
        $sql = 'SELECT a.id, a.client_id, a.scope, a.created_at, a.last_used_at, a.revoked,
                       c.name AS client_name
                FROM oauth_authorizations a
                LEFT JOIN clients c ON c.client_id = a.client_id
                WHERE a.user_id = :uid AND a.revoked = 0';
        $params = [':uid' => $userId];

        $ttl = Config::int('CONSENT_TTL', 0);
        if ($ttl > 0) {
            $sql .= ' AND a.last_used_at >= :cutoff';
            $params[':cutoff'] = Clock::at(time() - $ttl);
        }

        return Database::all($sql . ' ORDER BY a.created_at DESC', $params);
    }
}
