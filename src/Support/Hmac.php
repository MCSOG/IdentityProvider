<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

use Mcsog\Idp\Http\Request;

/**
 * HMAC request signing, used for the two server-to-server calls that remain:
 * the headless sign-in a client starts with its own secret, and the
 * back-channel logout notification this server sends out.
 *
 * message = timestamp + "." + nonce + "." + raw_body
 * signature = hex(hmac_sha256(message, secret))
 */
final class Hmac
{
    public static function verify(Request $request, string $secret, string $prefix, int $maxSkew = 300): bool
    {
        if ($secret === '') {
            return false;
        }
        $timestamp = $request->header('X-' . $prefix . '-Timestamp');
        $nonce = $request->header('X-' . $prefix . '-Nonce');
        $signature = $request->header('X-' . $prefix . '-Signature');

        if (!is_string($timestamp) || !is_string($nonce) || !is_string($signature)) {
            return false;
        }
        if (!ctype_digit($timestamp) || abs(time() - (int) $timestamp) > $maxSkew) {
            return false;
        }
        if ($nonce === '' || strlen($nonce) > 128) {
            return false;
        }

        $message = $timestamp . '.' . $nonce . '.' . $request->rawBody();
        $expected = hash_hmac('sha256', $message, $secret);
        if (!hash_equals($expected, $signature)) {
            return false;
        }

        return self::rememberNonce($nonce);
    }

    /**
     * Signatures for the request body, as ready-to-send header lines.
     *
     * `$prefix` names the header set: `Headless` for a client that starts a
     * sign-in, `OAuth` for the back-channel logout notification that this
     * server sends out. Both use the same message format, so the signing side
     * and the verification side cannot drift apart.
     *
     * @return list<string>
     */
    public static function sign(string $body, string $secret, string $prefix): array
    {
        $timestamp = (string) time();
        $nonce = Crypto::token(12);
        $signature = hash_hmac('sha256', $timestamp . '.' . $nonce . '.' . $body, $secret);

        return [
            'X-' . $prefix . '-Timestamp: ' . $timestamp,
            'X-' . $prefix . '-Nonce: ' . $nonce,
            'X-' . $prefix . '-Signature: ' . $signature,
        ];
    }

    private static function rememberNonce(string $nonce): bool
    {
        try {
            Database::insert('nonces', ['nonce' => $nonce, 'created_at' => Clock::now()]);
            return true;
        } catch (\Throwable $e) {
            // Duplicate nonce => replay attempt.
            return false;
        }
    }
}
