<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Http\Request;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Cors;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\UrlPolicy;

final class ClientRepository
{
    /** Wrong-secret budget per IP before `authenticate()` refuses outright. */
    private const AUTH_FAILURE_LIMIT = 30;
    private const AUTH_FAILURE_WINDOW = 300;

    /** Grants the token endpoint can serve. */
    public const GRANT_TYPES = [
        'authorization_code',
        'refresh_token',
        'password',
        'client_credentials',
        'urn:ietf:params:oauth:grant-type:device_code',
    ];

    /**
     * Default for a new client: the flows every relying party needs, and nothing
     * that silently widens its privileges. `implicit` is deliberately absent —
     * OAuth 2.0 still *supports* it (see RESPONSE_TYPES), but a client has to
     * opt in.
     */
    public const DEFAULT_GRANT_TYPES = [
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:device_code',
    ];

    /** Response types the authorization endpoint can serve. */
    public const RESPONSE_TYPES = [
        'code',
        'token',
        'id_token',
        'id_token token',
        'code id_token',
        'code token',
        'code id_token token',
    ];

    public const DEFAULT_RESPONSE_TYPES = ['code'];

    /**
     * Protocol profiles a client can be set to.
     *
     * Both share the same endpoints — the version is a per-client setting, not a
     * path prefix. `oauth21` adds the OAuth 2.1 restrictions (authorization code
     * only, PKCE always, no implicit/hybrid, no password/client_credentials).
     */
    public const OAUTH2 = 'oauth2';
    public const OAUTH21 = 'oauth21';
    public const PROTOCOL_VERSIONS = [self::OAUTH2, self::OAUTH21];
    public const DEFAULT_PROTOCOL_VERSION = self::OAUTH2;

    public const DEFAULT_SCOPES = ['openid', 'basic', 'profile', 'email', 'offline_access'];

    /** @return array<string, mixed>|null */
    public static function find(string $clientId): ?array
    {
        return Database::one('SELECT * FROM clients WHERE client_id = :cid', [':cid' => $clientId]);
    }

    public static function isConfidential(array $client): bool
    {
        return ($client['type'] ?? 'public') === 'confidential';
    }

    /**
     * Which protocol profile governs this client's requests.
     *
     * Unknown or empty values fall back to OAuth 2.0, so a client that predates
     * the column keeps behaving exactly as before.
     */
    public static function protocolVersion(array $client): string
    {
        $value = strtolower(trim((string) ($client['protocol_version'] ?? '')));
        return in_array($value, self::PROTOCOL_VERSIONS, true) ? $value : self::DEFAULT_PROTOCOL_VERSION;
    }

    /**
     * The profile actually in force for a request: the client's own setting,
     * unless the caller already resolved one (`$override`).
     *
     * Both protocol-aware servers resolve it through here, so the rule lives in
     * exactly one place.
     *
     * @param array<string, mixed> $client
     */
    public static function profileFor(array $client, ?string $override = null): string
    {
        return $override ?? self::protocolVersion($client);
    }

    /**
     * Browser origins this client may be called from (CORS).
     *
     * Empty means "no cross-origin access at all", which is the safe default.
     *
     * @return list<string>
     */
    public static function allowedOrigins(array $client): array
    {
        $decoded = json_decode((string) ($client['allowed_origins'] ?? '[]'), true);
        if (!is_array($decoded)) {
            return [];
        }
        $out = [];
        foreach ($decoded as $origin) {
            if (is_string($origin) && $origin !== '') {
                $out[] = $origin;
            }
        }

        return $out;
    }

    /**
     * Token-endpoint grants this client is allowed to use.
     *
     * @return list<string>
     */
    public static function grantTypes(array $client): array
    {
        $decoded = json_decode((string) ($client['grant_types'] ?? '[]'), true);
        if (!is_array($decoded) || $decoded === []) {
            return self::DEFAULT_GRANT_TYPES;
        }
        $allowed = array_values(array_intersect(array_filter($decoded, 'is_string'), self::GRANT_TYPES));
        return $allowed === [] ? self::DEFAULT_GRANT_TYPES : $allowed;
    }

    public static function allowsGrant(array $client, string $grantType): bool
    {
        return in_array($grantType, self::grantTypes($client), true);
    }

    /**
     * Authorization-endpoint response types this client is allowed to use.
     *
     * @return list<string>
     */
    public static function responseTypes(array $client): array
    {
        $decoded = json_decode((string) ($client['response_types'] ?? '[]'), true);
        if (!is_array($decoded) || $decoded === []) {
            return self::DEFAULT_RESPONSE_TYPES;
        }
        $allowed = array_values(array_intersect(array_filter($decoded, 'is_string'), self::RESPONSE_TYPES));
        return $allowed === [] ? self::DEFAULT_RESPONSE_TYPES : $allowed;
    }

    /**
     * @param list<string> $types already parsed and normalised by the caller
     */
    public static function allowsResponseType(array $client, array $types): bool
    {
        if ($types === []) {
            return false;
        }
        $candidate = self::normalizeResponseType($types);
        foreach (self::responseTypes($client) as $allowedType) {
            if (self::normalizeResponseType(explode(' ', $allowedType)) === $candidate) {
                return true;
            }
        }
        return false;
    }

    /**
     * Is this a response type the authorization endpoint can serve at all?
     *
     * A capability check; whether a *particular* client may use it is
     * allowsResponseType().
     *
     * @param list<string> $types
     */
    public static function isKnownResponseType(array $types): bool
    {
        if ($types === []) {
            return false;
        }
        $candidate = self::normalizeResponseType($types);
        foreach (self::RESPONSE_TYPES as $known) {
            if (self::normalizeResponseType(explode(' ', $known)) === $candidate) {
                return true;
            }
        }
        return false;
    }

    /**
     * Canonical form of a response type, so `code id_token` and `id_token code`
     * compare equal (RFC 6749 §3.1.1 treats the order as insignificant).
     *
     * @param list<string> $types
     */
    public static function normalizeResponseType(array $types): string
    {
        sort($types);
        return implode(' ', $types);
    }

    /**
     * Keep only the grants this server can serve, falling back to the defaults
     * when nothing usable was given.
     *
     * @param list<string> $requested
     * @return list<string>
     */
    public static function normalizeGrantTypes(array $requested): array
    {
        $grants = array_values(array_intersect($requested, self::GRANT_TYPES));
        return $grants === [] ? self::DEFAULT_GRANT_TYPES : $grants;
    }

    /**
     * Keep only the response types this server can serve, falling back to the
     * defaults when nothing usable was given.
     *
     * @param list<string> $requested
     * @return list<string>
     */
    public static function normalizeResponseTypes(array $requested): array
    {
        $responses = array_values(array_intersect($requested, self::RESPONSE_TYPES));
        return $responses === [] ? self::DEFAULT_RESPONSE_TYPES : $responses;
    }

    /**
     * Per-client PKCE policy: true = always, false = never, null = use the
     * server default for the namespace being called.
     */
    public static function requiresPkce(array $client): ?bool
    {
        $value = $client['require_pkce'] ?? null;
        if ($value === null || $value === '') {
            return null;
        }
        return (int) $value === 1;
    }

    /** @return list<string> */
    public static function redirectUris(array $client): array
    {
        $decoded = json_decode((string) ($client['redirect_uris'] ?? '[]'), true);
        if (is_array($decoded)) {
            return array_values(array_filter($decoded, 'is_string'));
        }
        return [];
    }

    /**
     * Where the application lives, for display next to its name (`scheme://host[:port]`).
     *
     * `$preferredUri` is the callback actually in play in this request: when it
     * belongs to the client, its origin is the one shown, exactly like the old
     * system derived it. Otherwise the client's first registered redirect URI
     * (else its first allowed origin) is used. Returns '' when there is neither.
     *
     * Derived instead of asked for: what a user is shown must be a value an
     * administrator has already reviewed, not free text.
     */
    public static function homepage(array $client, ?string $preferredUri = null): string
    {
        $uris = self::redirectUris($client);
        if ($preferredUri !== null && $preferredUri !== '' && in_array($preferredUri, $uris, true)) {
            $origin = self::originOf($preferredUri);
            if ($origin !== '') {
                return $origin;
            }
        }

        foreach (array_merge($uris, self::allowedOrigins($client)) as $candidate) {
            $origin = self::originOf($candidate);
            if ($origin !== '') {
                return $origin;
            }
        }

        return '';
    }

    /** `scheme://host[:port]` of a URL, or '' when it has no scheme and host. */
    private static function originOf(string $url): string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return '';
        }
        $origin = $parts['scheme'] . '://' . $parts['host'];
        if (isset($parts['port'])) {
            $origin .= ':' . $parts['port'];
        }
        return $origin;
    }

    public static function redirectUriAllowed(array $client, string $redirectUri): bool
    {
        if ($redirectUri === '') {
            return false;
        }
        foreach (self::redirectUris($client) as $allowed) {
            if (hash_equals($allowed, $redirectUri)) {
                return true;
            }
            // RFC 8252: loopback redirects may vary the port for native apps.
            if (self::isLoopbackMatch($allowed, $redirectUri)) {
                return true;
            }
        }
        return false;
    }

    private static function isLoopbackMatch(string $allowed, string $requested): bool
    {
        if (str_contains($allowed, '#') || str_contains($requested, '#')) {
            return false;
        }
        $a = parse_url($allowed);
        $b = parse_url($requested);
        if ($a === false || $b === false || !isset($a['host'], $b['host'])) {
            return false;
        }
        if (isset($a['user']) || isset($a['pass']) || isset($a['fragment'])
            || isset($b['user']) || isset($b['pass']) || isset($b['fragment'])) {
            return false;
        }
        $loopbacks = ['127.0.0.1', '::1', '[::1]', 'localhost'];
        if (!in_array($a['host'], $loopbacks, true) || $a['host'] !== $b['host']) {
            return false;
        }
        return ($a['scheme'] ?? '') === ($b['scheme'] ?? '')
            && ($a['path'] ?? '') === ($b['path'] ?? '')
            && ($a['query'] ?? '') === ($b['query'] ?? '');
    }

    /** @return list<string> */
    public static function allowedScopes(array $client): array
    {
        $scopes = Scope::decode($client['scope_allowed'] ?? null);
        return $scopes === [] ? self::defaultScopes() : $scopes;
    }

    /** @return list<string> */
    public static function defaultScopes(): array
    {
        return self::DEFAULT_SCOPES;
    }

    /**
     * The failure bucket shared by every endpoint that verifies a client_secret
     * (`/oauth/token`, `/oauth/revoke`, `/oauth/introspect`, `/headless/authorize`):
     * keyed per IP, so a guesser cannot lock a real client out, and shared, so a
     * second path cannot hand out a fresh budget.
     */
    private static function secretFailureKey(?string $ip): string
    {
        return 'client_auth:' . (string) $ip;
    }

    /** Has this address used up its budget of wrong client secrets? */
    public static function clientSecretLockedOut(?string $ip): bool
    {
        return Logger::failuresLockedOut(self::secretFailureKey($ip), self::AUTH_FAILURE_LIMIT, self::AUTH_FAILURE_WINDOW);
    }

    /** Charge one wrong client secret against `clientSecretLockedOut()`. */
    public static function recordClientSecretFailure(?string $ip): void
    {
        Logger::recordFailure(self::secretFailureKey($ip), self::AUTH_FAILURE_LIMIT, self::AUTH_FAILURE_WINDOW);
    }

    /**
     * Authenticate a client for the token/revocation/introspection endpoints.
     * Supports client_secret_basic, client_secret_post and public clients
     * (no secret, verified by client_id only).
     *
     * @return array<string, mixed>|null the client on success
     */
    public static function authenticate(Request $request): ?array
    {
        $ip = $request->ip();
        if (self::clientSecretLockedOut($ip)) {
            return null;
        }

        $clientId = null;
        $clientSecret = null;

        $auth = $request->header('Authorization');
        if (is_string($auth) && preg_match('/^Basic\s+(.+)$/i', trim($auth), $m)) {
            $decoded = base64_decode(trim($m[1]), true);
            if ($decoded !== false && str_contains($decoded, ':')) {
                [$clientId, $clientSecret] = explode(':', $decoded, 2);
                $clientId = urldecode($clientId);
                $clientSecret = urldecode($clientSecret);
            }
        }

        if ($clientId === null) {
            $clientId = $request->str('client_id');
        }
        if ($clientSecret === null && $request->str('client_secret') !== '') {
            $clientSecret = $request->str('client_secret');
        }

        if ($clientId === '') {
            return null;
        }

        $client = self::find($clientId);
        if ($client === null) {
            self::recordClientSecretFailure($ip);
            return null;
        }
        if (empty($client['approved'])) {
            return null;
        }

        if (self::isConfidential($client)) {
            if ($clientSecret === null || $clientSecret === '' || !self::verifySecret($client, $clientSecret)) {
                self::recordClientSecretFailure($ip);
                return null;
            }
        }

        return $client;
    }

    public static function verifySecret(array $client, string $secret): bool
    {
        $stored = (string) ($client['client_secret_hash'] ?? '');
        if ($stored === '') {
            return false;
        }
        return Crypto::verifySecret($secret, $stored);
    }

    public static function plaintextSecret(array $client): string
    {
        $enc = (string) ($client['client_secret_enc'] ?? '');
        if ($enc === '') {
            return '';
        }
        return Crypto::decrypt($enc, 'client-secret');
    }

    public static function storeSecret(int $clientRowId, string $secret): void
    {
        Database::update('clients', [
            'client_secret_hash' => Crypto::hashSecret($secret),
            'client_secret_enc' => Crypto::encrypt($secret, 'client-secret'),
        ], ['id' => $clientRowId]);
    }

    /** @param array<string, mixed> $data */
    public static function create(array $data): int
    {
        return Database::insert('clients', array_merge([
            'client_id' => 'c_' . Crypto::randomHex(8),
            'client_secret_hash' => null,
            'client_secret_enc' => null,
            'name' => '',
            'type' => 'public',
            'redirect_uris' => '[]',
            'domain' => null,
            'verification_token' => null,
            'verified' => 1,
            'approved' => 1,
            'logout_callback_url' => null,
            'allowed_origins' => '[]',
            'scope_allowed' => json_encode(self::defaultScopes()),
            'grant_types' => json_encode(self::DEFAULT_GRANT_TYPES),
            'response_types' => json_encode(self::DEFAULT_RESPONSE_TYPES),
            'require_pkce' => null,
            'protocol_version' => self::DEFAULT_PROTOCOL_VERSION,
            'owner_id' => null,
            'review_status' => 'approved',
            'created_at' => Clock::now(),
        ], $data));
    }

    /** @return list<array<string, mixed>> */
    public static function all(): array
    {
        return Database::all('SELECT * FROM clients ORDER BY id DESC');
    }

    /** @return list<array<string, mixed>> */
    public static function byOwner(int $ownerId): array
    {
        return Database::all('SELECT * FROM clients WHERE owner_id = :o ORDER BY id DESC', [':o' => $ownerId]);
    }

    /** @return array<string, mixed>|null */
    public static function findOwnedBy(int $id, int $ownerId): ?array
    {
        return Database::one('SELECT * FROM clients WHERE id = :id AND owner_id = :o', [':id' => $id, ':o' => $ownerId]);
    }

    /**
     * Delete a client and everything that keeps it working.
     *
     * The admin console and the self-service app page both delete clients, so the
     * whole teardown lives here — otherwise one of them forgets a table. Access
     * tokens matter most: a resource server presenting one is not checked against
     * the client row (`TokenService::userinfo()` trusts the token itself), so
     * tokens left behind keep a deleted application alive until they expire.
     */
    public static function delete(string $clientId): void
    {
        Database::transaction(static function () use ($clientId): void {
            Database::execute('DELETE FROM oauth_codes WHERE client_id = :c', [':c' => $clientId]);
            Database::execute('DELETE FROM oauth_authorizations WHERE client_id = :c', [':c' => $clientId]);
            Database::execute('DELETE FROM oauth_access_tokens WHERE client_id = :c', [':c' => $clientId]);
            Database::execute('DELETE FROM oauth_refresh_tokens WHERE client_id = :c', [':c' => $clientId]);
            Database::execute('DELETE FROM device_flow WHERE client_id = :c', [':c' => $clientId]);
            Database::execute('DELETE FROM login_requests WHERE client_id = :c', [':c' => $clientId]);
            Database::delete('clients', ['client_id' => $clientId]);
        });
    }

    /**
     * Validate and normalise a client creation/update payload.
     *
     * Shared by `AdminController` and `DeveloperController` so both consoles
     * apply the same URL, scope and OAuth-policy rules while still allowing
     * role-specific options:
     *
     *   - `strictName` (bool, default false): require 2–100 characters (`invalid_name`)
     *     instead of any non-empty string (`missing_name`, max 255).
     *   - `maxRedirectUris` (int, default 10, 0 = unlimited): cap redirect URI count.
     *   - `strictScopes` (bool, default true): intersect requested scopes with
     *     `Scope::SUPPORTED`; when false, keeps non-empty strings as provided.
     *   - `defaultScopes` (list<string>, default `self::DEFAULT_SCOPES`): fallback
     *     when the resulting scope list is empty.
     *   - `allowCustomGrants` (bool, default true): allow custom `grant_types`
     *     normalised against `self::GRANT_TYPES`, else force `self::DEFAULT_GRANT_TYPES`.
     *   - `allowCustomResponses` (bool, default true): allow custom `response_types`
     *     normalised against `self::RESPONSE_TYPES`, else force `self::DEFAULT_RESPONSE_TYPES`.
     *   - `validateOrigins` (bool, default false): validate and normalise
     *     `allowed_origins` via `Cors`.
     *
     * @param array<string, mixed> $raw
     * @param array{
     *   strictName?: bool,
     *   maxRedirectUris?: int,
     *   strictScopes?: bool,
     *   defaultScopes?: list<string>,
     *   allowCustomGrants?: bool,
     *   allowCustomResponses?: bool,
     *   validateOrigins?: bool
     * } $options
     * @return array{ok: true, data: array<string, mixed>}|array{ok: false, error: string, value?: string}
     */
    public static function validatePayload(array $raw, array $options = []): array
    {
        $strictName = (bool) ($options['strictName'] ?? false);
        $maxRedirectUris = isset($options['maxRedirectUris']) ? (int) $options['maxRedirectUris'] : 10;
        $strictScopes = (bool) ($options['strictScopes'] ?? true);
        $defaultScopes = isset($options['defaultScopes']) && is_array($options['defaultScopes'])
            ? array_values(array_filter($options['defaultScopes'], 'is_string'))
            : self::defaultScopes();
        $allowCustomGrants = (bool) ($options['allowCustomGrants'] ?? true);
        $allowCustomResponses = (bool) ($options['allowCustomResponses'] ?? true);
        $validateOrigins = (bool) ($options['validateOrigins'] ?? false);

        $name = trim((string) ($raw['name'] ?? ''));
        if ($strictName) {
            if (mb_strlen($name) < 2 || mb_strlen($name) > 100) {
                return ['ok' => false, 'error' => 'invalid_name'];
            }
        } elseif ($name === '' || mb_strlen($name) > 255) {
            return ['ok' => false, 'error' => $name === '' ? 'missing_name' : 'invalid_name'];
        }

        $type = strtolower(trim((string) ($raw['type'] ?? 'public')));
        if (!in_array($type, ['public', 'confidential'], true)) {
            return ['ok' => false, 'error' => 'invalid_type'];
        }

        $urisRaw = $raw['redirect_uris'] ?? [];
        $uris = is_array($urisRaw)
            ? array_values(array_filter(array_map(static fn (mixed $v): string => trim((string) $v), $urisRaw), static fn (string $v): bool => $v !== ''))
            : [];
        if ($uris === []) {
            return ['ok' => false, 'error' => $strictName ? 'invalid_redirect_uris' : 'missing_redirect_uri'];
        }
        if ($maxRedirectUris > 0 && count($uris) > $maxRedirectUris) {
            return ['ok' => false, 'error' => 'invalid_redirect_uris'];
        }
        foreach ($uris as $uri) {
            if (!UrlPolicy::isAllowedRedirect($uri)) {
                return ['ok' => false, 'error' => 'invalid_redirect_uri', 'value' => $uri];
            }
        }

        $logout = trim((string) ($raw['logout_callback_url'] ?? ''));
        if ($logout !== '' && !UrlPolicy::isAllowedCallback($logout)) {
            return ['ok' => false, 'error' => 'invalid_logout_callback_url'];
        }

        $scopesRaw = $raw['scopes'] ?? ($raw['allowed_scopes'] ?? []);
        $scopes = is_array($scopesRaw)
            ? array_values(array_unique(array_filter(array_map(static fn (mixed $v): string => trim((string) $v), $scopesRaw), static fn (string $v): bool => $v !== '')))
            : [];
        if ($strictScopes) {
            $scopes = array_values(array_intersect($scopes, Scope::SUPPORTED));
        }
        if ($scopes === []) {
            $scopes = $defaultScopes;
        }

        $grantsRaw = isset($raw['grant_types']) && is_array($raw['grant_types'])
            ? array_values(array_filter($raw['grant_types'], 'is_string'))
            : [];
        $grants = $allowCustomGrants
            ? self::normalizeGrantTypes($grantsRaw)
            : self::DEFAULT_GRANT_TYPES;

        $responsesRaw = isset($raw['response_types']) && is_array($raw['response_types'])
            ? array_values(array_filter($raw['response_types'], 'is_string'))
            : [];
        $responses = $allowCustomResponses
            ? self::normalizeResponseTypes($responsesRaw)
            : self::DEFAULT_RESPONSE_TYPES;

        if (in_array('authorization_code', $grants, true) && $responses === []) {
            $responses = self::DEFAULT_RESPONSE_TYPES;
        }

        $pkceRaw = $raw['require_pkce'] ?? null;
        $pkceValue = match (is_bool($pkceRaw) ? ($pkceRaw ? '1' : '0') : strtolower(trim((string) ($pkceRaw ?? 'inherit')))) {
            '1', 'true', 'required' => 1,
            '0', 'false', 'never' => 0,
            default => null,
        };

        $protocolRaw = strtolower(trim((string) ($raw['protocol_version'] ?? self::DEFAULT_PROTOCOL_VERSION)));
        $protocolVersion = in_array($protocolRaw, self::PROTOCOL_VERSIONS, true)
            ? $protocolRaw
            : self::DEFAULT_PROTOCOL_VERSION;

        $origins = [];
        if ($validateOrigins && isset($raw['allowed_origins']) && is_array($raw['allowed_origins'])) {
            foreach ($raw['allowed_origins'] as $origin) {
                $originStr = trim((string) $origin);
                if ($originStr === '') {
                    continue;
                }
                if (!Cors::isValidOrigin($originStr)) {
                    return ['ok' => false, 'error' => 'invalid_allowed_origins', 'value' => $originStr];
                }
                $origins[] = Cors::normalizeOrigin($originStr);
            }
            $origins = array_values(array_unique($origins));
        }

        return [
            'ok' => true,
            'data' => [
                'name' => $name,
                'type' => $type,
                'redirect_uris' => $uris,
                'logout_callback_url' => $logout,
                'scopes' => $scopes,
                'grant_types' => $grants,
                'response_types' => $responses,
                'require_pkce' => $pkceValue,
                'protocol_version' => $protocolVersion,
                'allowed_origins' => $origins,
            ],
        ];
    }

    public static function isApproved(array $client): bool
    {
        return (int) ($client['approved'] ?? 0) === 1;
    }

    /** The developer-facing review state, derived from the record when needed. */
    public static function reviewStatus(array $client): string
    {
        $status = (string) ($client['review_status'] ?? '');
        if ($status !== '') {
            return $status;
        }
        return (int) ($client['approved'] ?? 0) === 1 ? 'approved' : 'pending';
    }
}
