<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Session-backed CSRF protection.
 */
final class Csrf
{
    private const KEY = '_csrf_token';

    public static function token(): string
    {
        if (empty($_SESSION[self::KEY])) {
            $_SESSION[self::KEY] = Crypto::token(24);
        }
        return (string) $_SESSION[self::KEY];
    }

    public static function verify(?string $token): bool
    {
        if (!is_string($token) || $token === '' || empty($_SESSION[self::KEY])) {
            return false;
        }
        return hash_equals((string) $_SESSION[self::KEY], $token);
    }

    public static function requireValid(?string $token): void
    {
        if (!self::verify($token)) {
            http_response_code(400);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['error' => 'invalid_csrf']);
            exit;
        }
    }
}
