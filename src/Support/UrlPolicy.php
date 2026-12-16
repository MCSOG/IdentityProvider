<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Validation for the URLs a client may register with us.
 *
 * Two classes of URL matter:
 *
 *  - redirect URIs, which the browser is sent to. They must be absolute
 *    http(s) URLs without credentials or fragments;
 *  - server-to-server callbacks (logout / SSO notifications), which **our
 *    server** requests. These are an SSRF sink, so they must not point at
 *    loopback, private, link-local or reserved addresses.
 *
 * Both are validated here so the admin UI, the developer self-service API and
 * the notifier itself all apply the same rules.
 */
final class UrlPolicy
{
    /**
     * Is this usable as an OAuth `redirect_uri`?
     */
    public static function isAllowedRedirect(string $url): bool
    {
        $url = trim($url);
        if ($url === '') {
            return false;
        }
        if (str_contains($url, '#')) {
            return false;
        }
        $parts = self::parse($url);
        if ($parts === null || !isset($parts['host'])) {
            return false;
        }
        if (!in_array($parts['scheme'], ['http', 'https'], true)) {
            return false;
        }
        if (isset($parts['fragment']) && $parts['fragment'] !== '') {
            return false;
        }

        return true;
    }

    /**
     * Is this usable as a server-to-server callback URL?
     *
     * Rejects anything that is not a public http(s) endpoint. Loopback and
     * private addresses are refused unless `ALLOW_PRIVATE_CALLBACKS=true`, which
     * exists only so a local development setup can be exercised end to end.
     */
    public static function isAllowedCallback(string $url): bool
    {
        $url = trim($url);
        if ($url === '' || str_contains($url, '#')) {
            return false;
        }
        $parts = self::parse($url);
        if ($parts === null || !isset($parts['host'])) {
            return false;
        }
        if (!in_array($parts['scheme'], ['http', 'https'], true)) {
            return false;
        }
        if (isset($parts['fragment']) && $parts['fragment'] !== '') {
            return false;
        }
        if (Config::bool('ALLOW_PRIVATE_CALLBACKS', false)) {
            return true;
        }

        return self::resolveCallbackTarget($url) !== null;
    }

    /**
     * Validate a callback URL and resolve its target IP so the HTTP client can
     * pin the connection (preventing DNS rebinding and IPv6 SSRF).
     *
     * Resolves both IPv4 (A) and IPv6 (AAAA) records and rejects the target if
     * ANY resolved address is non-public (unless `ALLOW_PRIVATE_CALLBACKS=true`).
     *
     * @return array{host: string, port: int, ip: string}|null
     */
    public static function resolveCallbackTarget(string $url): ?array
    {
        $url = trim($url);
        if ($url === '' || str_contains($url, '#')) {
            return null;
        }
        $parts = self::parse($url);
        if ($parts === null || !isset($parts['host'])) {
            return null;
        }
        if (!in_array($parts['scheme'], ['http', 'https'], true)) {
            return null;
        }
        if (isset($parts['fragment']) && $parts['fragment'] !== '') {
            return null;
        }

        $allowPrivate = Config::bool('ALLOW_PRIVATE_CALLBACKS', false);
        $rawHost = strtolower((string) $parts['host']);
        $host = trim($rawHost, '[]');
        $port = self::effectivePort($parts);

        if (!$allowPrivate) {
            if (in_array($host, ['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'], true)) {
                return null;
            }
            if (str_ends_with($host, '.local') || str_ends_with($host, '.internal') || str_ends_with($host, '.localhost')) {
                return null;
            }
        }

        // A literal IP address can be checked directly.
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (!$allowPrivate && !self::isPublicIp($host)) {
                return null;
            }
            return ['host' => $host, 'port' => $port, 'ip' => $host];
        }

        // Resolve both IPv4 (A) and IPv6 (AAAA) records.
        $addresses = [];
        $hasV4FromDns = false;
        if (function_exists('dns_get_record')) {
            $aRecords = @dns_get_record($host, DNS_A);
            if (is_array($aRecords)) {
                foreach ($aRecords as $record) {
                    if (!empty($record['ip']) && is_string($record['ip'])) {
                        $addresses[] = $record['ip'];
                        $hasV4FromDns = true;
                    }
                }
            }
            $aaaaRecords = @dns_get_record($host, DNS_AAAA);
            if (is_array($aaaaRecords)) {
                foreach ($aaaaRecords as $record) {
                    if (!empty($record['ipv6']) && is_string($record['ipv6'])) {
                        $addresses[] = $record['ipv6'];
                    }
                }
            }
        }

        if (!$hasV4FromDns) {
            $fallback = @gethostbynamel($host);
            if (is_array($fallback)) {
                foreach ($fallback as $ip) {
                    if (is_string($ip) && $ip !== '') {
                        $addresses[] = $ip;
                    }
                }
            }
        }

        $addresses = array_values(array_unique($addresses));
        if ($addresses === []) {
            return null;
        }

        if (!$allowPrivate) {
            foreach ($addresses as $address) {
                if (!self::isPublicIp($address)) {
                    return null;
                }
            }
        }

        return ['host' => $host, 'port' => $port, 'ip' => $addresses[0]];
    }

    /**
     * Normalise a caller-supplied in-app path (a `return` / `next` parameter).
     *
     * Anything that is not a plain site-relative path is replaced by the
     * fallback. Note the backslash check: browsers normalise `\` to `/`, so
     * `/\evil.com` would otherwise be sent off-site as `//evil.com`.
     */
    public static function safeLocalPath(string $value, string $fallback = '/account'): string
    {
        if ($value === '' || $value[0] !== '/' || str_starts_with($value, '//')) {
            return $fallback;
        }
        if (str_contains($value, '\\') || preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
            return $fallback;
        }

        return $value;
    }

    /**
     * Do two URLs address the same resource?
     *
     * Used to check a caller-supplied `post_logout_redirect_uri` against a URL a
     * client registered. A prefix test is **not** enough: `…/logout@evil.com`
     * shares a prefix with `…/logout`, and `parse_url` reads `logout@evil.com`
     * as userinfo for host `evil.com` — i.e. an open redirect. Scheme, host and
     * port must match exactly (host case-insensitively), as must path and query;
     * a trailing slash on the path is ignored because it names the same resource.
     */
    public static function sameUrl(string $candidate, string $registered): bool
    {
        $a = self::parse(trim($candidate));
        $b = self::parse(trim($registered));
        if ($a === null || $b === null || !isset($a['host'], $b['host'])) {
            return false;
        }
        if ($a['scheme'] !== $b['scheme']) {
            return false;
        }
        if (strcasecmp((string) $a['host'], (string) $b['host']) !== 0) {
            return false;
        }
        if (self::effectivePort($a) !== self::effectivePort($b)) {
            return false;
        }

        return self::normalizedPath($a) === self::normalizedPath($b)
            && (string) ($a['query'] ?? '') === (string) ($b['query'] ?? '');
    }

    /** The port a URL really connects to (an implicit default is made explicit). */
    private static function effectivePort(array $parts): int
    {
        if (isset($parts['port'])) {
            return (int) $parts['port'];
        }
        return $parts['scheme'] === 'https' ? 443 : 80;
    }

    private static function normalizedPath(array $parts): string
    {
        $path = (string) ($parts['path'] ?? '');
        return $path === '' ? '/' : (rtrim($path, '/') ?: '/');
    }

    private static function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        // Reject IPv4-mapped IPv6 addresses (::ffff:0:0/96) pointing at non-public IPv4.
        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $mappedV4 = @inet_ntop(substr($packed, 12, 4));
            return $mappedV4 !== false && self::isPublicIp($mappedV4);
        }
        // Reject RFC 6598 Shared Address Space (100.64.0.0/10).
        if (strlen($packed) === 4 && ord($packed[0]) === 100 && (ord($packed[1]) & 0xC0) === 64) {
            return false;
        }
        return true;
    }

    /** @return array<string, mixed>|null */
    private static function parse(string $url): ?array
    {
        if ($url === '' || str_contains($url, '\\') || preg_match('/[\x00-\x20]/', $url) === 1) {
            return null;
        }
        $parts = parse_url($url);
        if ($parts === false || !is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        // Credentials in the URL are never legitimate here and are a classic
        // parser-confusion vector.
        if (isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $parts['scheme'] = strtolower((string) $parts['scheme']);

        return $parts;
    }
}
