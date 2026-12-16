<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http;

final class Response
{
    /** @param array<string, mixed> $payload */
    public static function json(array $payload, int $status = 200, ?string $cacheControl = null): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: ' . ($cacheControl ?? 'no-store'));
        echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    public static function oauthError(string $error, ?string $description = null, int $status = 400): void
    {
        $payload = ['error' => $error];
        if ($description !== null) {
            $payload['error_description'] = $description;
        }
        self::json($payload, $status);
    }

    public static function redirect(string $url, int $status = 302): void
    {
        http_response_code($status);
        header('Location: ' . $url);
    }

    public static function noContent(): void
    {
        http_response_code(204);
    }

    public static function isSecure(): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        if (($_SERVER['SERVER_PORT'] ?? '') === '443') {
            return true;
        }
        if (\Mcsog\Idp\Support\Config::bool('TRUST_PROXY', false)) {
            $proto = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '';
            if (strtolower((string) $proto) === 'https') {
                return true;
            }
        }
        return false;
    }
}
