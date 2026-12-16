<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Config;

/**
 * Decides which profile fields a user still has to provide.
 *
 * Accounts are created on the first QQ-bot sign-in and start out with nothing
 * but a QQ number, so personal data is collected lazily — only when a flow
 * actually needs it:
 *
 *   - `REQUIRED_PROFILE_FIELDS` (config) is a global floor, default `nickname`
 *   - scope `profile` needs a nickname
 *   - scope `email` / `mail` needs a **confirmed** email address (one the account
 *     has proven by following the mailed link — see EmailRepository)
 *
 * The authorization endpoint uses this to send the user to /account?complete=1
 * instead of rendering a consent screen the user cannot meaningfully approve.
 */
final class ProfileCompleteness
{
    /** Scope => fields that the scope requires. */
    private const SCOPE_REQUIREMENTS = [
        'profile' => ['nickname'],
        'email' => ['email'],
        'mail' => ['mailbox'],
    ];

    /** Human-readable labels for every supported field. */
    public const LABELS = [
        'nickname' => '昵称',
        'email' => '邮箱地址',
        'mailbox' => '分配的邮箱账号',
    ];

    /**
     * Fields required for the given scopes (config floor + scope rules).
     *
     * @param list<string> $scopes
     * @return list<string>
     */
    public static function required(array $scopes): array
    {
        $fields = [];
        foreach (self::configured() as $field) {
            $fields[$field] = true;
        }
        foreach ($scopes as $scope) {
            foreach (self::SCOPE_REQUIREMENTS[$scope] ?? [] as $field) {
                $fields[$field] = true;
            }
        }
        return array_keys($fields);
    }

    /**
     * Which of the scope-required fields the user is still missing.
     *
     * @param array<string, mixed> $user
     * @param list<string> $scopes
     * @return list<string>
     */
    public static function missing(array $user, array $scopes): array
    {
        return self::missingIn($user, self::required($scopes));
    }

    /**
     * Which of an explicit field list the user is still missing.
     *
     * @param array<string, mixed> $user
     * @param list<string> $fields
     * @return list<string>
     */
    public static function missingIn(array $user, array $fields): array
    {
        if ($fields === []) {
            return [];
        }
        $profile = isset($user['id']) ? UserRepository::profile((int) $user['id']) : [];
        $missing = [];
        foreach ($fields as $field) {
            if (!self::has($user, $profile, $field)) {
                $missing[] = $field;
            }
        }
        return $missing;
    }

    /** Comma/space separated list => whitelisted field names. */
    public static function filterFields(string $raw): array
    {
        $fields = [];
        foreach (preg_split('/[\s,]+/', $raw) ?: [] as $field) {
            $field = strtolower(trim($field));
            if ($field !== '' && isset(self::LABELS[$field])) {
                $fields[$field] = true;
            }
        }
        return array_keys($fields);
    }

    /** @return list<string> */
    public static function configured(): array
    {
        return self::filterFields(Config::str('REQUIRED_PROFILE_FIELDS', 'nickname'));
    }

    /** @param list<string> $fields @return array<string, string> */
    public static function labels(array $fields): array
    {
        $out = [];
        foreach ($fields as $field) {
            $out[$field] = self::LABELS[$field] ?? $field;
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $profile
     */
    private static function has(array $user, array $profile, string $field): bool
    {
        if ($field === 'email') {
            // "Confirmed", not merely "typed": an application that asks for the
            // address can only ever be given one the account has proven (that is
            // the only kind that reaches `users.email` and the claims), so the
            // gate has to look at exactly the same thing. Typing an address
            // therefore does *not* finish the task — the completion form keeps
            // the user on the page, next to a 「发送确认邮件」 button, until the
            // mailed link has been followed.
            $userId = (int) ($user['id'] ?? 0);

            return $userId > 0 && EmailRepository::hasVerifiedPrimary($userId);
        }

        if ($field === 'mailbox') {
            // `mail` scope requires an active mailbox assigned to this account,
            // not a self-added contact email address.
            $userId = (int) ($user['id'] ?? 0);

            return $userId > 0 && MailboxRepository::hasActiveMailbox($userId);
        }

        $value = match ($field) {
            'nickname' => $profile['nickname'] ?? null,
            default => null,
        };

        return is_string($value) && trim($value) !== '';
    }
}
