<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

use Mcsog\Idp\Http\Request;

/**
 * Cross-Origin Resource Sharing for the browser-facing OAuth endpoints.
 *
 * A public client that runs in a browser (a SPA) has to call `/oauth/token` and
 * `/oauth/userinfo` from its own origin, so those endpoints must answer with the
 * right `Access-Control-*` headers — and answer the preflight `OPTIONS` at all,
 * which the router would otherwise 404.
 *
 * Only origins an administrator registered on the client (`allowed_origins`) are
 * echoed back. `Access-Control-Allow-Origin: *` is used exclusively for the
 * public discovery documents, which carry no credentials.
 */
final class Cors
{
    /**
     * Endpoints a browser may call cross-origin. The authorization endpoint is
     * deliberately absent: it is a top-level navigation, not a fetch.
     *
     * @var list<string>
     */
    private const API_PATHS = [
        '/oauth/token',
        '/oauth/userinfo',
        '/oidc/userinfo',
        '/oauth/revoke',
        '/oauth/introspect',
    ];

    private const DISCOVERY_PATHS = [
        '/.well-known/openid-configuration',
        '/.well-known/oauth-authorization-server',
        '/.well-known/jwks.json',
        '/oidc/jwks.json',
        '/oidc/.well-known/openid-configuration',
    ];

    private const ALLOWED_HEADERS = 'Authorization, Content-Type, X-Requested-With';
    private const MAX_AGE = '600';

    /**
     * Is this a well-formed origin an administrator may register?
     *
     * Strict: `scheme://host[:port]` and nothing else — no path, no trailing
     * slash, no query. Used when validating client input.
     */
    public static function isValidOrigin(string $origin): bool
    {
        $origin = trim($origin);
        if ($origin === '' || $origin !== self::normalizeOrigin($origin)) {
            return false;
        }
        $parts = parse_url($origin);
        return $parts !== false && !isset($parts['path'], $parts['query'], $parts['fragment']);
    }

    /**
     * Reduce an origin to the form a browser sends in the `Origin` header:
     * lower-cased `scheme://host[:port]`. Returns '' when it is not usable.
     *
     * A path is ignored rather than rejected — browsers never send one, and this
     * way `https://app.example.com/` still matches.
     */
    public static function normalizeOrigin(string $origin): string
    {
        $parts = parse_url(trim($origin));
        if ($parts === false || !isset($parts['scheme'], $parts['host'])) {
            return '';
        }
        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            return '';
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return '';
        }
        $host = strtolower((string) $parts['host']);
        if ($host === '') {
            return '';
        }
        $port = isset($parts['port']) ? ':' . (int) $parts['port'] : '';

        return $scheme . '://' . $host . $port;
    }

    /**
     * Is this browser origin registered on a client?
     *
     * Reads `clients.allowed_origins` (a JSON array) and caches the result for
     * the request — the list is small and changes only when an administrator
     * edits a client.
     */
    public static function originAllowed(string $origin): bool
    {
        $origin = self::normalizeOrigin($origin);
        if ($origin === '') {
            return false;
        }
        return in_array($origin, self::registeredOrigins(), true);
    }

    /** @return list<string> */
    private static function registeredOrigins(): array
    {
        static $origins = null;
        if ($origins !== null) {
            return $origins;
        }
        $origins = [];
        try {
            $rows = Database::all(
                'SELECT allowed_origins FROM clients WHERE approved = 1 AND allowed_origins IS NOT NULL AND allowed_origins <> "" AND allowed_origins <> "[]"'
            );
            foreach ($rows as $row) {
                $decoded = json_decode((string) $row['allowed_origins'], true);
                if (!is_array($decoded)) {
                    continue;
                }
                foreach ($decoded as $candidate) {
                    if (!is_string($candidate)) {
                        continue;
                    }
                    $normalized = self::normalizeOrigin($candidate);
                    if ($normalized !== '' && !in_array($normalized, $origins, true)) {
                        $origins[] = $normalized;
                    }
                }
            }
        } catch (\Throwable $e) {
            Logger::file('cors_origins_error', ['error' => $e->getMessage()]);
        }

        return $origins;
    }

    /**
     * Apply CORS to this request, or short-circuit a preflight.
     *
     * @return bool true when a preflight was answered and the caller must stop
     */
    public static function handle(Request $request): bool
    {
        $path = rtrim($request->path(), '/');
        if ($path === '') {
            $path = '/';
        }

        $isApi = in_array($path, self::API_PATHS, true);
        $isDiscovery = in_array($path, self::DISCOVERY_PATHS, true);
        if (!$isApi && !$isDiscovery) {
            return false;
        }

        $method = $request->method();
        $origin = trim((string) $request->header('Origin', ''));

        if ($isDiscovery) {
            // Public metadata: safe to share with any origin, no credentials.
            header('Access-Control-Allow-Origin: *');
            header('Access-Control-Allow-Methods: GET, OPTIONS');
            header('Access-Control-Allow-Headers: ' . self::ALLOWED_HEADERS);
            header('Access-Control-Max-Age: ' . self::MAX_AGE);
        } elseif ($origin !== '' && self::originAllowed($origin)) {
            // Echo the exact origin: it is the only value that works together
            // with credentials, and we never reflect an unregistered one.
            header('Access-Control-Allow-Origin: ' . $origin);
            header('Access-Control-Allow-Credentials: true');
            header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
            header('Access-Control-Allow-Headers: ' . self::ALLOWED_HEADERS);
            header('Access-Control-Max-Age: ' . self::MAX_AGE);
            // The response depends on the Origin header, so caches must not
            // reuse it for a different one.
            header('Vary: Origin');
        }

        if ($method !== 'OPTIONS') {
            return false;
        }

        // Preflight: answer it here so the router never sees it. A preflight for
        // an origin we do not know still gets a 204 with no CORS headers, which
        // makes the browser block the real request — the intended outcome.
        http_response_code(204);
        header('Content-Length: 0');
        return true;
    }
}
