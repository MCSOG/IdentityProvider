<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Minimal SMTP client (no dependencies).
 *
 * Configured through the MAIL_* keys. When MAIL_HOST is empty the message is
 * written to the log channel instead, so the link can still be recovered by an
 * administrator on a freshly installed instance.
 */
final class Mailer
{
    public static function isConfigured(): bool
    {
        return Config::str('MAIL_HOST') !== '';
    }

    public static function send(string $to, string $subject, string $body): bool
    {
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            return false;
        }

        if (!self::isConfigured()) {
            self::logUndelivered($to, $subject, $body);
            return false;
        }

        try {
            self::smtp($to, $subject, $body);
            Logger::file('mail_sent', ['to' => $to, 'subject' => $subject]);
            return true;
        } catch (\Throwable $e) {
            Logger::file('mail_error', ['to' => $to, 'subject' => $subject, 'error' => $e->getMessage()]);
            return false;
        }
    }

    /**
     * Record a message that could not be delivered because SMTP is not
     * configured.
     *
     * The body carries password-reset and e-mail-verification links, i.e. live
     * single-use tokens. It is therefore NEVER written to the regular log
     * channel: only the envelope is logged, and the body is persisted solely
     * when the operator explicitly opts in with `MAIL_LOG_BODY=true` — into a
     * separate, mode-0600 file that is not part of the normal log rotation.
     */
    private static function logUndelivered(string $to, string $subject, string $body): void
    {
        Logger::file('mail_unsent', ['to' => $to, 'subject' => $subject]);

        if (!Config::bool('MAIL_LOG_BODY', false)) {
            return;
        }

        $dir = (string) Config::get('LOG_DIR', IDP_ROOT . '/storage/logs');
        $dir = rtrim($dir, '/\\');
        if ($dir === '' || (!is_dir($dir) && !@mkdir($dir, 0700, true)) || !is_writable($dir)) {
            return;
        }
        $file = $dir . '/mail-outbox-' . gmdate('Y-m-d') . '.log';
        @file_put_contents(
            $file,
            json_encode([
                'ts' => gmdate('c'),
                'to' => $to,
                'subject' => $subject,
                'body' => $body,
            ], JSON_UNESCAPED_UNICODE) . PHP_EOL,
            FILE_APPEND | LOCK_EX
        );
        @chmod($file, 0600);
    }

    private static function smtp(string $to, string $subject, string $body): void
    {
        $host = Config::str('MAIL_HOST');
        $port = Config::int('MAIL_PORT', 587);
        $encryption = strtolower(Config::str('MAIL_ENCRYPTION', 'tls')); // tls | ssl | none
        $user = Config::str('MAIL_USER');
        $pass = Config::str('MAIL_PASS');
        $from = Config::str('MAIL_FROM');
        if (!filter_var($from, FILTER_VALIDATE_EMAIL)) {
            // A malformed MAIL_FROM would end up verbatim in `MAIL FROM:<…>`,
            // i.e. inside the SMTP dialogue. Fall back to a derived address.
            $from = 'no-reply@' . (parse_url(Config::str('APP_URL', 'localhost'), PHP_URL_HOST) ?: 'localhost');
        }
        $fromName = Config::str('MAIL_FROM_NAME', Config::str('APP_NAME'));
        $timeout = 20;

        $remote = ($encryption === 'ssl' ? 'ssl://' : '') . $host . ':' . $port;
        $context = stream_context_create([
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true],
        ]);
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client($remote, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
        if ($socket === false) {
            throw new \RuntimeException('smtp_connect_failed: ' . $errstr);
        }
        stream_set_timeout($socket, $timeout);

        try {
            self::expect($socket, [220], 'greeting');

            $ehloName = parse_url(Config::str('APP_URL', 'localhost'), PHP_URL_HOST) ?: 'localhost';
            self::command($socket, 'EHLO ' . $ehloName, [250], 'ehlo');

            if ($encryption === 'tls' || $encryption === 'starttls') {
                self::command($socket, 'STARTTLS', [220], 'starttls');
                if (@stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
                    throw new \RuntimeException('smtp_starttls_failed');
                }
                self::command($socket, 'EHLO ' . $ehloName, [250], 'ehlo_tls');
            }

            if ($user !== '') {
                self::command($socket, 'AUTH LOGIN', [334], 'auth');
                self::command($socket, base64_encode($user), [334], 'auth_user');
                self::command($socket, base64_encode($pass), [235], 'auth_pass');
            }

            self::command($socket, 'MAIL FROM:<' . $from . '>', [250], 'mail_from');
            self::command($socket, 'RCPT TO:<' . $to . '>', [250, 251], 'rcpt_to');
            self::command($socket, 'DATA', [354], 'data');

            $payload = self::message($from, $fromName, $to, $subject, $body);
            // SMTP dot-stuffing.
            $payload = (string) preg_replace('/^\./m', '..', $payload);
            fwrite($socket, $payload . "\r\n.\r\n");
            self::expect($socket, [250], 'data_end');

            self::command($socket, 'QUIT', [221], 'quit');
        } finally {
            fclose($socket);
        }
    }

    private static function message(string $from, string $fromName, string $to, string $subject, string $body): string
    {
        $encodedSubject = function_exists('mb_encode_mimeheader')
            ? mb_encode_mimeheader($subject, 'UTF-8', 'B')
            : $subject;

        $headers = [
            'From: ' . self::address($from, $fromName),
            'To: ' . self::address($to, ''),
            'Subject: ' . $encodedSubject,
            'Date: ' . gmdate('D, d M Y H:i:s') . ' +0000',
            'Message-ID: <' . Crypto::randomHex(16) . '@' . (parse_url(Config::str('APP_URL', 'localhost'), PHP_URL_HOST) ?: 'localhost') . '>',
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: 8bit',
        ];

        // Normalise line endings for SMTP.
        $body = str_replace(["\r\n", "\r"], "\n", $body);

        return implode("\r\n", $headers) . "\r\n\r\n" . str_replace("\n", "\r\n", $body);
    }

    private static function address(string $email, string $name): string
    {
        if ($name === '') {
            return '<' . $email . '>';
        }
        $encoded = function_exists('mb_encode_mimeheader')
            ? mb_encode_mimeheader($name, 'UTF-8', 'B')
            : $name;
        return $encoded . ' <' . $email . '>';
    }

    /** @param resource $socket @param list<int> $codes */
    private static function command($socket, string $command, array $codes, string $stage): void
    {
        fwrite($socket, $command . "\r\n");
        self::expect($socket, $codes, $stage);
    }

    /** @param resource $socket @param list<int> $codes */
    private static function expect($socket, array $codes, string $stage): void
    {
        $response = '';
        while (($line = fgets($socket, 1024)) !== false) {
            $response .= $line;
            // A multi-line reply continues while the 4th character is '-'.
            if (strlen($line) < 4 || $line[3] !== '-') {
                break;
            }
        }
        if ($response === '') {
            throw new \RuntimeException('smtp_no_response:' . $stage);
        }
        $code = (int) substr($response, 0, 3);
        if (!in_array($code, $codes, true)) {
            throw new \RuntimeException('smtp_' . $stage . '_failed:' . trim($response));
        }
    }
}
