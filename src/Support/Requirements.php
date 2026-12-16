<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Requirements of the PHP build itself.
 *
 * Without this check a missing extension surfaces deep in the code as something
 * like "Call to undefined function Mcsog\Idp\Support\mysqli_report()", which
 * points at the wrong thing entirely: that call is fine, the PHP build is not.
 * One sentence at startup saves the hunt.
 *
 * Everything listed here is used unconditionally on the normal request path:
 *   mysqli   — every database access (Database)
 *   mbstring — mb_strlen()/mb_substr() on nicknames, bios, labels and notes
 *   openssl  — id_token signing (Jwt) and client-secret encryption (Crypto)
 *   Argon2id — every account password (UserRepository)
 */
final class Requirements
{
    /** extension => what the application needs it for */
    private const EXTENSIONS = [
        'mysqli' => '数据库访问',
        'mbstring' => '中文昵称、简介与备注的长度和截断',
        'openssl' => 'id_token 签名（JWKS）与客户端密钥加密',
    ];

    /**
     * Everything this PHP cannot do, and why it matters.
     *
     * @return array<string, string> requirement => reason
     */
    public static function missing(): array
    {
        $missing = [];
        foreach (self::EXTENSIONS as $extension => $reason) {
            if (!extension_loaded($extension)) {
                $missing[$extension] = $reason;
            }
        }

        // Not an extension: Argon2id support is a compile-time choice of the PHP
        // build (the official Windows/Linux packages have it). Without it every
        // password operation dies on an undefined constant.
        if (!defined('PASSWORD_ARGON2ID')) {
            $missing['PASSWORD_ARGON2ID'] = '口令哈希（Argon2id）';
        }

        return $missing;
    }

    /** Stop with one readable message when this PHP cannot run the application. */
    public static function verify(): void
    {
        $missing = self::missing();
        if ($missing === []) {
            return;
        }

        $reasons = [];
        foreach ($missing as $name => $reason) {
            $reasons[] = $name . '（' . $reason . '）';
        }

        $lines = [
            'MCSOG IdP 无法运行：当前 PHP ' . PHP_VERSION . ' 缺少必需的能力 —— ' . implode('、', $reasons) . '。',
            '修法：在 php.ini 里去掉对应行的注释（例如 extension=mysqli），确认 extension_dir 指向这个 PHP 自己的 ext 目录，然后重启 PHP / Apache。',
            '核对：`php -m` 列出已加载的扩展；`php -i | findstr extension_dir`（Windows）或 `php -i | grep extension_dir`（Linux）。',
            'phpstudy 里常同时装了几个 PHP 版本：要改的是 Apache（或 php-cgi）实际加载的那一个的 php.ini，改完必须重启 Apache。',
            '如果缺的是 PASSWORD_ARGON2ID，这个 PHP 是自行编译的 —— 需要带 --with-password-argon2 重编，或换成官方发行包。',
        ];
        $text = implode(PHP_EOL, $lines);

        Logger::file('requirements', ['php' => PHP_VERSION, 'missing' => array_keys($missing)]);

        if (PHP_SAPI === 'cli') {
            fwrite(STDERR, $text . PHP_EOL);
            exit(1);
        }

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/html; charset=utf-8');
        }
        echo '<!doctype html><meta charset="utf-8"><title>MCSOG IdP — 环境检查未通过</title>'
            . '<pre style="font:14px/1.8 ui-monospace,SFMono-Regular,Consolas,monospace;'
            . 'white-space:pre-wrap;margin:32px auto;max-width:860px">'
            . htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
            . '</pre>';
        exit(1);
    }
}
