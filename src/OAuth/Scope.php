<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

final class Scope
{
    /**
     * Every scope this IdP understands. Single source of truth for the
     * discovery document, the client defaults and both consoles.
     *
     * @var list<string>
     */
    public const SUPPORTED = [
        'openid',
        'sub',
        'id',
        'basic',
        'profile',
        'email',
        'qq',
        'offline_access',
        'mail',
    ];

    /** Scopes that carry a human-readable description. */
    private const LABELS = [
        'openid' => '确认你的身份',
        'sub' => '读取你的永久账号标识（sub）',
        'id' => '读取你的永久账号标识（sub）',
        'basic' => '读取你的基本账号信息（显示名、昵称、头像）',
        'profile' => '读取你的完整资料（显示名、昵称、头像、个人简介）',
        'email' => '读取你的邮箱地址',
        'qq' => '读取你绑定的 QQ 号',
        'offline_access' => '保持登录状态，并在你不在场时刷新访问权限',
        'mail' => '访问你的邮箱账号（Postfix / Dovecot）',
    ];

    /** @return list<string> */
    public static function supported(): array
    {
        return self::SUPPORTED;
    }

    /** @param list<string> $scopes */
    public static function has(array $scopes, string $scope): bool
    {
        return in_array($scope, $scopes, true);
    }

    /**
     * True when two scope lists hold the same scopes, whatever the order.
     *
     * Used where a stored list is compared with what a form (or another system)
     * sent: the order is not part of the meaning, so it must not look like a
     * change.
     *
     * @param list<string> $a
     * @param list<string> $b
     */
    public static function same(array $a, array $b): bool
    {
        $a = array_values(array_unique($a));
        $b = array_values(array_unique($b));
        sort($a);
        sort($b);
        return $a === $b;
    }

    /** @return list<string> */
    public static function parse(?string $scope): array
    {
        if ($scope === null || trim($scope) === '') {
            return [];
        }
        $parts = preg_split('/\s+/', trim($scope)) ?: [];
        return array_values(array_unique(array_filter($parts, static fn (string $s): bool => $s !== '')));
    }

    /** @param list<string> $scopes */
    public static function join(array $scopes): string
    {
        return implode(' ', array_values(array_unique($scopes)));
    }

    /**
     * Read the `scope` column of a token / code / device row.
     *
     * The column is JSON, but rows written by the legacy system (or by hand) may
     * hold a space-delimited string, so both are accepted.
     *
     * @return list<string>
     */
    public static function decode(mixed $raw): array
    {
        if (is_array($raw)) {
            return array_values(array_filter($raw, 'is_string'));
        }
        $decoded = json_decode((string) $raw, true);
        if (is_array($decoded)) {
            return array_values(array_filter($decoded, 'is_string'));
        }
        return self::parse(is_string($raw) ? $raw : null);
    }

    /**
     * Normalise the requested scopes against what a client is allowed to ask for.
     * Unknown/unauthorised scopes are dropped (RFC 6749 §3.3). Never bypasses
     * `$allowed`: default scopes are intersected with `$allowed`, and an empty
     * result is returned as `[]` so callers can reject with `invalid_scope`.
     *
     * @param list<string> $requested
     * @param list<string> $allowed
     * @return list<string>
     */
    public static function normalize(array $requested, array $allowed): array
    {
        if ($requested === []) {
            $requested = ['openid', 'profile'];
        }
        $result = [];
        foreach ($requested as $scope) {
            if (in_array($scope, $allowed, true) && !in_array($scope, $result, true)) {
                $result[] = $scope;
            }
        }
        return $result;
    }

    /** @param list<string> $scopes */
    public static function describe(array $scopes): string
    {
        $out = [];
        foreach ($scopes as $scope) {
            $out[] = self::LABELS[$scope] ?? $scope;
        }
        return implode("\n", $out);
    }
}
