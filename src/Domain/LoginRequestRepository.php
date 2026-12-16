<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;

/**
 * The `login_requests` table — the QQ-bot login codes.
 *
 * The robot writes this table itself (it has SELECT/UPDATE on it and never calls
 * the HTTP API), so this class only covers what the IdP has to do:
 *
 *   - `POST /oauth/create_login_code` inserts a row and hands the caller the
 *     `poll_secret`;
 *   - `GET /oauth/login_status` (the browser) and `POST /oauth/poll_login` (a
 *     relying party that wants an authorization code) read it back.
 *
 * Both readers must apply exactly the same rules:
 *
 *   - only the party that created the code may poll it (`poll_secret`);
 *   - expiry applies to every status, including `verified`;
 *   - a verified code is delivered exactly once.
 *
 * Those rules live here so the two readers cannot drift apart.
 */
final class LoginRequestRepository
{
    /**
     * How long a login code stays valid: five minutes, and that is a promise to
     * the user (the page counts it down) and to the robot (it refuses a row
     * whose `expires_at` has passed). Deliberately not a `.env` key.
     */
    public const CODE_TTL = 300;

    /** Statuses that are already final: no transition, no delivery. */
    private const FINAL_STATUSES = ['expired', 'cancelled', 'consumed'];

    /**
     * Create a login code and return its plaintext value.
     *
     * The row shape lives here so the two creation paths (`/oauth/create_login_code`
     * and the headless endpoint) cannot disagree about which columns matter.
     *
     * The meta written here is what an out-of-band confirmer shows the user —
     * the QQ robot's message is built from `app_name`, `site_url` and `scopes` —
     * and the fields are filled in from the client record (see
     * `describeClient()`), not left to the caller.
     *
     * @param array<string, mixed> $meta extra keys to store with the code
     * @param string|null $pollSecret when given, polling the code requires it
     */
    public static function create(
        string $clientId,
        ?string $redirectUri,
        array $meta = [],
        ?string $pollSecret = null
    ): string {
        $redirectUri = $redirectUri === null || $redirectUri === '' ? null : $redirectUri;
        if ($pollSecret !== null && $pollSecret !== '') {
            $meta['poll_secret_hash'] = Crypto::hash($pollSecret);
        }
        if ($redirectUri !== null) {
            $meta['redirect_uri'] = $redirectUri;
        }
        $meta = self::describeClient($clientId, $redirectUri, $meta);

        $loginCode = Crypto::code(8);
        Database::insert('login_requests', [
            'login_code_hash' => Crypto::hash($loginCode),
            'client_id' => $clientId === '' ? null : $clientId,
            'redirect_uri' => $redirectUri,
            'meta' => json_encode($meta, JSON_UNESCAPED_UNICODE),
            'verify_code_hash' => null,
            'qq_id' => null,
            'status' => 'pending',
            'created_at' => Clock::now(),
            'expires_at' => Clock::at(time() + self::CODE_TTL),
            'verified_at' => null,
        ]);

        return $loginCode;
    }

    /**
     * Stamp the application's own name and origin onto a login code's meta.
     *
     * These are the fields an out-of-band confirmer shows the user, and the old
     * system filled them in on this side too (its authorize/headless endpoints
     * wrote `app_name`, `site_url` and `scopes` from the client row before
     * asking for a code). The values are recomputed here for the same reason:
     * in this API shape the same keys also arrive in the request body, so the
     * server derives them instead of taking the caller's word for them. A
     * request that names things correctly sees exactly what it asked for.
     *
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    private static function describeClient(string $clientId, ?string $redirectUri, array $meta): array
    {
        $client = $clientId === ''
            ? null
            : Database::one(
                'SELECT client_id, name, redirect_uris, allowed_origins, scope_allowed FROM clients WHERE client_id = :c',
                [':c' => $clientId]
            );

        if ($client === null) {
            // Never trust caller-supplied display metadata when no registered
            // client is bound to this login request.
            $meta['app_name'] = Config::str('APP_NAME', 'MCSOG ID');
            $meta['site_url'] = rtrim(Config::str('APP_URL', ''), '/');
            $meta['scopes'] = '';
            return $meta;
        }

        $meta['app_name'] = (string) $client['name'];
        $meta['site_url'] = ClientRepository::homepage($client, $redirectUri);

        // A display hint may name scopes, but strictly intersected with what
        // this client is allowed to request (no fallback to unauthorized scopes).
        if (array_key_exists('scopes', $meta)) {
            $requested = [];
            if (is_string($meta['scopes'])) {
                $requested = Scope::parse($meta['scopes']);
            } elseif (is_array($meta['scopes'])) {
                $requested = array_values(array_unique(array_filter(
                    $meta['scopes'],
                    static fn (mixed $s): bool => is_string($s) && $s !== ''
                )));
            }
            $meta['scopes'] = Scope::join(array_values(array_intersect(
                $requested,
                ClientRepository::allowedScopes($client)
            )));
        }

        return $meta;
    }

    /** @return array<string, mixed>|null */
    public static function findByCode(string $loginCode): ?array
    {
        if ($loginCode === '') {
            return null;
        }
        return Database::one(
            'SELECT * FROM login_requests WHERE login_code_hash = :h',
            [':h' => Crypto::hash($loginCode)]
        );
    }

    /**
     * The decoded `meta` column of a row.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public static function meta(array $row): array
    {
        $meta = json_decode((string) ($row['meta'] ?? '{}'), true);
        return is_array($meta) ? $meta : [];
    }

    /**
     * Did the caller create this login code?
     *
     * The secret is always mandatory: rows without a recorded `poll_secret_hash`
     * are rejected so secretless polling is never possible.
     *
     * @param array<string, mixed> $row
     */
    public static function pollSecretMatches(array $row, string $pollSecret): bool
    {
        $expected = (string) (self::meta($row)['poll_secret_hash'] ?? '');
        if ($expected === '' || $pollSecret === '') {
            return false;
        }
        return hash_equals($expected, Crypto::hash($pollSecret));
    }

    /**
     * The status to report, after expiry has been applied to it.
     *
     * @param array<string, mixed> $row
     */
    public static function effectiveStatus(array $row): string
    {
        $status = (string) $row['status'];
        if (in_array($status, self::FINAL_STATUSES, true)) {
            return $status;
        }
        if (Clock::ts((string) $row['expires_at']) >= time()) {
            return $status;
        }
        Database::update('login_requests', ['status' => 'expired'], ['id' => (int) $row['id']]);
        return 'expired';
    }

    /**
     * Claim a verified code exactly once.
     *
     * Replaying one would hand out a second browser session for the same
     * account. Callers apply expiry first (`effectiveStatus()`), so an expired
     * code can never reach this point.
     *
     * @param array<string, mixed> $row
     */
    public static function claimVerified(array $row): bool
    {
        return Database::execute(
            "UPDATE login_requests SET status = 'consumed' WHERE id = :id AND status = 'verified'",
            [':id' => (int) $row['id']]
        ) === 1;
    }
}
