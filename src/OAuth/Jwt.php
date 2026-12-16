<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

use Mcsog\Idp\Support\Config;

/**
 * RS256 JWT signing + JWKS publication for OIDC id_token support.
 *
 * A keypair is generated lazily under storage/keys on first use. Multiple keys
 * are supported for rotation: every private-*.pem is published in the JWKS, and
 * OIDC_ACTIVE_KID picks the signing key (defaults to the newest).
 */
final class Jwt
{
    /** @param array<string, mixed> $claims */
    public static function sign(array $claims): string
    {
        [$kid, $privateKey] = self::signingKey();

        $header = ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $kid];
        $segments = [
            self::b64(json_encode($header, JSON_UNESCAPED_SLASHES)),
            self::b64(json_encode($claims, JSON_UNESCAPED_SLASHES)),
        ];
        $data = implode('.', $segments);

        $signature = '';
        if (!openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('jwt_sign_failed');
        }
        $segments[] = self::b64($signature);
        return implode('.', $segments);
    }

    /** @return array{keys: list<array<string, string>>} */
    public static function jwks(): array
    {
        $keys = [];
        foreach (self::publicKeys() as $info) {
            $keys[] = [
                'kty' => 'RSA',
                'use' => 'sig',
                'alg' => 'RS256',
                'kid' => $info['kid'],
                'n' => self::b64($info['n']),
                'e' => self::b64($info['e']),
            ];
        }
        return ['keys' => $keys];
    }

    /** @return array{0: string, 1: \OpenSSLAsymmetricKey} */
    private static function signingKey(): array
    {
        $dir = self::keyDir();
        $active = trim(Config::str('OIDC_ACTIVE_KID'));

        if ($active !== '') {
            if (preg_match('/\A[A-Za-z0-9._-]+\z/', $active) !== 1) {
                throw new \RuntimeException('oidc_active_kid_invalid');
            }
            $candidate = $dir . '/private-' . $active . '.pem';
            if (!is_file($candidate)) {
                throw new \RuntimeException('oidc_active_key_missing');
            }
            $keyFile = $candidate;
        } else {
            self::ensureKeyPair($dir);
            $files = glob($dir . '/private-*.pem') ?: [];
            sort($files);
            if ($files === []) {
                throw new \RuntimeException('oidc_key_missing');
            }
            $keyFile = end($files);
        }

        $pem = file_get_contents($keyFile);
        if ($pem === false) {
            throw new \RuntimeException('oidc_key_unreadable');
        }
        $key = openssl_pkey_get_private($pem);
        if ($key === false) {
            throw new \RuntimeException('oidc_key_unreadable');
        }
        // Filename is private-<kid>.pem
        $kid = substr(basename($keyFile), strlen('private-'), -strlen('.pem'));
        return [$kid, $key];
    }

    /** @return list<array{kid: string, n: string, e: string}> */
    private static function publicKeys(): array
    {
        $dir = self::keyDir();
        self::ensureKeyPair($dir);
        $out = [];
        foreach (glob($dir . '/public-*.pem') ?: [] as $file) {
            $key = openssl_pkey_get_public((string) file_get_contents($file));
            if ($key === false) {
                continue;
            }
            $details = openssl_pkey_get_details($key);
            if (!is_array($details) || !isset($details['rsa'])) {
                continue;
            }
            $out[] = [
                'kid' => substr(basename($file), 7, -4),
                'n' => $details['rsa']['n'],
                'e' => $details['rsa']['e'],
            ];
        }
        return $out;
    }

    private static function keyDir(): string
    {
        $dir = Config::str('OIDC_KEY_DIR', IDP_ROOT . '/storage/keys');
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException('oidc_key_dir_unwritable');
        }
        return $dir;
    }

    private static function ensureKeyPair(string $dir): void
    {
        if ((glob($dir . '/private-*.pem') ?: []) !== []) {
            return;
        }

        $lockPath = $dir . '/.keygen.lock';
        $lock = @fopen($lockPath, 'c');
        if ($lock === false) {
            throw new \RuntimeException('oidc_key_lock_failed');
        }

        try {
            if (!flock($lock, LOCK_EX)) {
                throw new \RuntimeException('oidc_key_lock_failed');
            }

            if ((glob($dir . '/private-*.pem') ?: []) !== []) {
                return;
            }

            $resource = openssl_pkey_new([
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);
            if ($resource === false) {
                throw new \RuntimeException('oidc_key_generation_failed');
            }

            $details = openssl_pkey_get_details($resource);
            if (!is_array($details) || empty($details['key']) || !is_string($details['key'])) {
                throw new \RuntimeException('oidc_key_details_failed');
            }
            $publicPem = $details['key'];
            $kid = substr(hash('sha256', $publicPem), 0, 16);

            $privatePem = '';
            if (!openssl_pkey_export($resource, $privatePem) || $privatePem === '') {
                throw new \RuntimeException('oidc_key_export_failed');
            }

            // Publish public key atomically BEFORE private key so JWKS never lags behind signing.
            $suffix = bin2hex(random_bytes(8));
            $pubTmp = $dir . '/.public-' . $kid . '.' . $suffix . '.tmp';
            $pubFinal = $dir . '/public-' . $kid . '.pem';
            $privTmp = $dir . '/.private-' . $kid . '.' . $suffix . '.tmp';
            $privFinal = $dir . '/private-' . $kid . '.pem';

            if (file_put_contents($pubTmp, $publicPem) === false) {
                @unlink($pubTmp);
                throw new \RuntimeException('oidc_public_key_write_failed');
            }
            @chmod($pubTmp, 0644);
            if (!rename($pubTmp, $pubFinal)) {
                @unlink($pubTmp);
                throw new \RuntimeException('oidc_public_key_publish_failed');
            }

            if (file_put_contents($privTmp, $privatePem) === false) {
                @unlink($privTmp);
                throw new \RuntimeException('oidc_private_key_write_failed');
            }
            @chmod($privTmp, 0600);
            if (!rename($privTmp, $privFinal)) {
                @unlink($privTmp);
                throw new \RuntimeException('oidc_private_key_publish_failed');
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function b64(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
