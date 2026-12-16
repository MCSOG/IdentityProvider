<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Cryptography helpers.
 *
 * - All opaque codes/tokens are stored HMAC-SHA256 hashed (never plaintext).
 * - Secrets/keys are stored AES-256-GCM encrypted with a context-bound key.
 */
final class Crypto
{
    private const ENC_PREFIX = 'enc:v1:';
    public const MIN_APP_KEY_BYTES = 16;

    public static function appKey(): string
    {
        $key = Config::str('APP_KEY');
        if ($key === '') {
            throw new \RuntimeException('APP_KEY is not configured; run the installer.');
        }
        // Support base64: prefixed keys, otherwise use raw string.
        if (str_starts_with($key, 'base64:')) {
            $decoded = base64_decode(substr($key, 7), true);
            if ($decoded === false || $decoded === '') {
                throw new \RuntimeException('APP_KEY has an invalid or empty base64 value.');
            }
            $key = $decoded;
        }
        if (strlen($key) < self::MIN_APP_KEY_BYTES) {
            throw new \RuntimeException('APP_KEY must be at least 16 bytes.');
        }
        return $key;
    }

    public static function hasValidAppKey(): bool
    {
        try {
            self::appKey();
            return true;
        } catch (\RuntimeException) {
            return false;
        }
    }

    /** Deterministic HMAC used to store codes/tokens at rest. */
    public static function hash(string $value): string
    {
        return hash_hmac('sha256', $value, self::appKey());
    }

    /** URL-safe random token (32 bytes => 43 chars). */
    public static function token(int $bytes = 32): string
    {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }

    /** Human-friendly code from an unambiguous alphabet. */
    public static function code(int $length = 8): string
    {
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
        $max = strlen($chars) - 1;
        $out = '';
        for ($i = 0; $i < $length; $i++) {
            $out .= $chars[random_int(0, $max)];
        }
        return $out;
    }

    public static function randomHex(int $bytes = 16): string
    {
        return bin2hex(random_bytes($bytes));
    }

    private static function contextKey(string $context): string
    {
        return hash('sha256', self::appKey() . '|' . $context, true);
    }

    public static function encrypt(?string $plain, string $context = 'secret'): string
    {
        $plain = (string) $plain;
        if ($plain === '') {
            return '';
        }
        $key = self::contextKey($context);
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) {
            throw new \RuntimeException('encryption_failed');
        }
        return self::ENC_PREFIX . base64_encode($iv . $tag . $cipher);
    }

    /**
     * Decrypt an `enc:v1:` AES-256-GCM value produced by encrypt().
     * Returns '' for empty, unprefixed, or invalid ciphertexts.
     */
    public static function decrypt(?string $stored, string $context = 'secret'): string
    {
        $stored = (string) $stored;
        if ($stored === '' || !str_starts_with($stored, self::ENC_PREFIX)) {
            return '';
        }
        $raw = base64_decode(substr($stored, strlen(self::ENC_PREFIX)), true);
        if ($raw === false || strlen($raw) < 29) {
            return '';
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain = openssl_decrypt($cipher, 'aes-256-gcm', self::contextKey($context), OPENSSL_RAW_DATA, $iv, $tag);
        return $plain === false ? '' : $plain;
    }

    public static function hashSecret(string $secret): string
    {
        return hash_hmac('sha256', $secret, self::appKey() . '|client-secret');
    }

    public static function verifySecret(string $secret, string $storedHash): bool
    {
        return hash_equals($storedHash, self::hashSecret($secret));
    }
}
