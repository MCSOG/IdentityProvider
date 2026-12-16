<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Minimal HTTP client for outbound calls (third-party OAuth, etc.).
 * Always verifies TLS; never disables peer verification.
 */
final class Http
{
    private const USER_AGENT = 'MCSOG-IdP/1.0';

    /**
     * @param list<string> $headers
     * @param array<string, mixed> $options Optional transport settings:
     *        - `pin_ip` (string): validated IP address to pin via CURLOPT_RESOLVE
     *        - `resolve` (list<string>|array{host:string,port:int,ip:string}): explicit CURLOPT_RESOLVE entries or target map
     * @return array{status: int, body: string}|null
     */
    private static function send(string $method, string $url, array $headers, ?string $body, int $timeout, array $options = []): ?array
    {
        $headers[] = 'User-Agent: ' . self::USER_AGENT;

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            if ($ch === false) {
                return null;
            }
            $curlOpts = [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_FOLLOWLOCATION => false,
            ];
            $resolveEntries = self::buildResolveOption($url, $options);
            if ($resolveEntries !== []) {
                $curlOpts[CURLOPT_RESOLVE] = $resolveEntries;
            }
            curl_setopt_array($ch, $curlOpts);
            if ($body !== null) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            }
            $response = curl_exec($ch);
            if ($response === false) {
                Logger::file('http_error', ['url' => self::redactUrl($url), 'error' => curl_error($ch)]);
                return null;
            }
            $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            return ['status' => $status, 'body' => (string) $response];
        }

        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headers),
                'content' => $body ?? '',
                'timeout' => $timeout,
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 0,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'allow_self_signed' => false,
            ],
        ]);
        $response = @file_get_contents($url, false, $context);
        if ($response === false) {
            return null;
        }
        $status = 0;
        if (isset($http_response_header) && is_array($http_response_header)) {
            foreach ($http_response_header as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m) === 1) {
                    $status = (int) $m[1];
                    break;
                }
            }
        }
        return ['status' => $status, 'body' => (string) $response];
    }

    /**
     * Build `CURLOPT_RESOLVE` entries from `$options['resolve']` or `$options['pin_ip']`.
     *
     * @param array<string, mixed> $options
     * @return list<string>
     */
    private static function buildResolveOption(string $url, array $options): array
    {
        $entries = [];

        if (isset($options['resolve']) && is_array($options['resolve'])) {
            $resolve = $options['resolve'];
            if (isset($resolve['host'], $resolve['port'], $resolve['ip'])
                && is_string($resolve['host'])
                && is_int($resolve['port'])
                && is_string($resolve['ip'])
            ) {
                $entry = self::formatResolveEntry($resolve['host'], $resolve['port'], $resolve['ip']);
                if ($entry !== null) {
                    $entries[] = $entry;
                }
            } else {
                foreach ($resolve as $item) {
                    if (is_string($item) && $item !== '') {
                        $entries[] = $item;
                    }
                }
            }
        }

        if (isset($options['pin_ip']) && is_string($options['pin_ip']) && $options['pin_ip'] !== '') {
            $parts = parse_url($url);
            if (is_array($parts) && isset($parts['scheme'], $parts['host'])) {
                $host = trim((string) $parts['host'], '[]');
                $port = isset($parts['port'])
                    ? (int) $parts['port']
                    : (strtolower((string) $parts['scheme']) === 'https' ? 443 : 80);
                $entry = self::formatResolveEntry($host, $port, $options['pin_ip']);
                if ($entry !== null && !in_array($entry, $entries, true)) {
                    $entries[] = $entry;
                }
            }
        }

        return $entries;
    }

    private static function formatResolveEntry(string $host, int $port, string $ip): ?string
    {
        $host = trim($host, '[]');
        $ip = trim($ip, '[]');
        if ($host === '' || $port <= 0 || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        // Literal IP hosts do not need DNS pinning.
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        $formattedIp = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        return $host . ':' . $port . ':' . $formattedIp;
    }

    /** Strip query string and fragment so secrets in URLs are never logged. */
    private static function redactUrl(string $url): string
    {
        $q = strpos($url, '?');
        if ($q !== false) {
            $url = substr($url, 0, $q);
        }
        $f = strpos($url, '#');
        if ($f !== false) {
            $url = substr($url, 0, $f);
        }
        return $url;
    }

    /** @param string $body */
    private static function decode(string $body): ?array
    {
        $json = json_decode($body, true);
        if (is_array($json)) {
            return $json;
        }
        // QQ answers its openid endpoint with a JSONP wrapper (`callback( {…}
        // );`); `fmt=json` avoids it, but a provider that ignores the parameter
        // should not become a hard failure. The unwrapped body is parsed before
        // the form-encoded fallback, which would mangle it.
        if (preg_match('/^\s*[A-Za-z_$][\w$]*\s*\(\s*(\{.*\})\s*\)\s*;?\s*$/s', $body, $m) === 1) {
            $json = json_decode($m[1], true);
            if (is_array($json)) {
                return $json;
            }
        }
        // Some providers (GitHub) may answer form-encoded.
        if (str_contains($body, '=')) {
            parse_str($body, $parsed);
            if (is_array($parsed) && $parsed !== []) {
                return $parsed;
            }
        }
        return null;
    }

    /**
     * @param list<string> $headers
     * @param array<string, mixed> $options
     * @return array<string, mixed>|null
     */
    public static function getJson(string $url, array $headers = [], int $timeout = 8, array $options = []): ?array
    {
        $headers[] = 'Accept: application/json';
        $response = self::send('GET', $url, $headers, null, $timeout, $options);
        if ($response === null || $response['status'] < 200 || $response['status'] >= 300) {
            return null;
        }
        return self::decode($response['body']);
    }

    /**
     * @param array<string, string> $fields
     * @param list<string> $headers
     * @param array<string, mixed> $options
     * @return array<string, mixed>|null
     */
    public static function postForm(string $url, array $fields, array $headers = [], int $timeout = 8, array $options = []): ?array
    {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $headers[] = 'Accept: application/json';
        $response = self::send('POST', $url, $headers, http_build_query($fields), $timeout, $options);
        if ($response === null || $response['status'] < 200 || $response['status'] >= 300) {
            return null;
        }
        return self::decode($response['body']);
    }

    /**
     * POST a raw body with custom headers (signed back-channel callbacks).
     *
     * @param list<string> $headers
     * @param array<string, mixed> $options
     * @return array{ok: bool, status: ?int, error: ?string, body: ?string}
     */
    public static function postBody(string $url, string $body, array $headers = [], int $timeout = 5, array $options = []): array
    {
        $response = self::send('POST', $url, $headers, $body, $timeout, $options);
        if ($response === null) {
            return ['ok' => false, 'status' => null, 'error' => 'request_failed', 'body' => null];
        }
        $ok = $response['status'] >= 200 && $response['status'] < 300;
        return [
            'ok' => $ok,
            'status' => $response['status'],
            'error' => $ok ? null : ('http_' . $response['status']),
            'body' => substr($response['body'], 0, 500),
        ];
    }
}
