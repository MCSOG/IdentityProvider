<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

/**
 * PKCE (RFC 7636). OAuth 2.1 requires PKCE for the authorization code flow
 * regardless of client type.
 */
final class Pkce
{
    public static function verify(?string $challenge, ?string $method, ?string $verifier): bool
    {
        if ($challenge === null || $challenge === '') {
            return false;
        }
        if ($verifier === null || $verifier === '') {
            return false;
        }
        // RFC 7636 §4.1: code_verifier must be 43..128 unreserved URI characters.
        $len = strlen($verifier);
        if ($len < 43 || $len > 128 || preg_match('/\A[A-Za-z0-9\-._~]+\z/', $verifier) !== 1) {
            return false;
        }
        if ($method === null || strtoupper(trim($method)) !== 'S256') {
            return false;
        }
        $computed = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        return hash_equals($challenge, $computed);
    }
}
