<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Database;

final class UserRepository
{
    /** @return array<string, mixed>|null */
    public static function find(int $id): ?array
    {
        return Database::one('SELECT * FROM users WHERE id = :id', [':id' => $id]);
    }

    /** @return array<string, mixed>|null */
    public static function findByEmail(string $email): ?array
    {
        return Database::one('SELECT * FROM users WHERE email = :email', [':email' => strtolower(trim($email))]);
    }

    /** @return array<string, mixed>|null */
    public static function findByUsername(string $username): ?array
    {
        return Database::one('SELECT * FROM users WHERE username = :u', [':u' => $username]);
    }

    /** @return array<string, mixed>|null */
    public static function findByQq(int $qqId): ?array
    {
        return Database::one('SELECT * FROM users WHERE qq_id = :qq', [':qq' => $qqId]);
    }

    /**
     * May this account be given a session or a token?
     *
     * Every login path (QQ bot, external provider, token grant, poll endpoints)
     * must ask this before establishing a session, otherwise a disabled account
     * keeps working through whichever flow it was already in.
     *
     * @param array<string, mixed>|null $user
     */
    public static function isActive(?array $user): bool
    {
        return $user !== null && (string) ($user['status'] ?? 'active') === 'active';
    }

    /**
     * Same question for a user id that may legitimately be absent.
     *
     * A `client_credentials` token has no resource owner, so `null`/`0` is
     * active by definition; anything else is looked up.
     */
    public static function isActiveId(?int $userId): bool
    {
        if ($userId === null || $userId <= 0) {
            return true;
        }
        return self::isActive(self::find($userId));
    }

    /**
     * Find a user by QQ number, or create one for it.
     * Used by the QQ-bot sign-in (see LoginCodeController).
     *
     * The username is derived from **our own id** (`u_<id>`), never from the QQ
     * number: a QQ-derived name showed up in the page header and, as
     * `preferred_username`, told every client the QQ number — which made the
     * `qq` scope pointless. The row needs an id before it can be named after
     * one, so it is first inserted under a throwaway name and renamed right
     * away; if the process dies in between, what is left behind is a harmless
     * `u_<random>`, never a QQ number.
     */
    public static function findOrCreateByQq(int $qqId, ?string $email = null, ?string $nickname = null): array
    {
        $user = self::findByQq($qqId);
        if ($user !== null) {
            return $user;
        }

        try {
            $id = Database::insert('users', [
                'username' => self::uniqueUsername('u_' . bin2hex(random_bytes(4))),
                'email' => $email !== null && $email !== '' ? strtolower($email) : null,
                'email_verified' => 0,
                'password_hash' => null,
                'qq_id' => $qqId,
                'role' => 'user',
                'status' => 'active',
                'created_at' => Clock::now(),
                'updated_at' => Clock::now(),
            ]);
        } catch (\mysqli_sql_exception $e) {
            // Two first-time sign-ins for the same QQ number can pass the lookup
            // above at the same time; the unique index on `qq_id` then rejects
            // the loser. That is not an error — the account exists after all.
            $user = self::findByQq($qqId);
            if ($user !== null) {
                return $user;
            }
            throw $e;
        }

        // The nickname starts out as the username — the same placeholder a
        // username-created account gets — so the required-profile floor is met
        // without publishing the QQ number as the account's display name.
        self::upsertProfile($id, ['nickname' => $nickname ?? self::assignGeneratedUsername($id)]);

        return self::find($id) ?? throw new \RuntimeException('user_create_failed');
    }

    /** Name an auto-created account after its own id, and return that name. */
    private static function assignGeneratedUsername(int $id): string
    {
        // `u_<digits>` is reserved against self-chosen names, so the only thing
        // this can collide with is a hand-made legacy name — a migrated
        // administrator login called `u_5`, say.
        $username = self::uniqueUsername('u_' . $id);
        Database::update('users', ['username' => $username, 'updated_at' => Clock::now()], ['id' => $id]);
        return $username;
    }

    public static function create(string $username, string $email, string $password, string $role = 'user'): int
    {
        $id = Database::insert('users', [
            'username' => $username,
            'email' => strtolower(trim($email)),
            'email_verified' => 0,
            'password_hash' => self::hashPassword($password),
            'qq_id' => null,
            'role' => $role,
            'status' => 'active',
            'created_at' => Clock::now(),
            'updated_at' => Clock::now(),
        ]);
        self::upsertProfile($id, ['nickname' => $username]);
        return $id;
    }

    public static function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public static function verifyPassword(array $user, string $password): bool
    {
        if (empty($user['password_hash'])) {
            return false;
        }
        return password_verify($password, (string) $user['password_hash']);
    }

    public static function updatePassword(int $userId, string $password): void
    {
        Database::update('users', [
            'password_hash' => self::hashPassword($password),
            'updated_at' => Clock::now(),
        ], ['id' => $userId]);
    }

    /** @param array<string, mixed> $fields */
    public static function upsertProfile(int $userId, array $fields): void
    {
        $existing = Database::one('SELECT user_id FROM user_profiles WHERE user_id = :id', [':id' => $userId]);
        if ($existing === null) {
            Database::insert('user_profiles', array_merge([
                'user_id' => $userId,
                'nickname' => null,
                'avatar_url' => null,
                'bio' => null,
                'updated_at' => Clock::now(),
            ], $fields));
            return;
        }
        $fields['updated_at'] = Clock::now();
        Database::update('user_profiles', $fields, ['user_id' => $userId]);
    }

    /** @return array<string, mixed> */
    public static function profile(int $userId): array
    {
        $row = Database::one('SELECT * FROM user_profiles WHERE user_id = :id', [':id' => $userId]);
        return $row ?? ['user_id' => $userId, 'nickname' => null, 'avatar_url' => null, 'bio' => null];
    }

    /** @return array<string, mixed>|null */
    public static function findByExternal(string $provider, string $providerUserId): ?array
    {
        return Database::one(
            'SELECT u.* FROM oauth_user_external_accounts e
             JOIN users u ON u.id = e.user_id
             WHERE e.provider = :p AND e.provider_user_id = :pid',
            [':p' => $provider, ':pid' => $providerUserId]
        );
    }

    /**
     * Bind an external identity to `$userId`.
     *
     * Conflict-aware: returns `true` when the binding was created or updated
     * for `$userId`, and `false` when `(provider, provider_user_id)` is already
     * owned by a different user (never reassigning or mutating another user's link).
     *
     * @param array<string, mixed> $meta
     */
    public static function linkExternal(int $userId, string $provider, string $providerUserId, ?string $email, array $meta = []): bool
    {
        return (bool) Database::transaction(static function () use ($userId, $provider, $providerUserId, $email, $meta): bool {
            $now = Clock::now();
            $encodedMeta = json_encode($meta, JSON_UNESCAPED_UNICODE);

            $inserted = Database::execute(
                'INSERT IGNORE INTO oauth_user_external_accounts
                    (user_id, provider, provider_user_id, account_email, meta, created_at, updated_at)
                 VALUES (:uid, :p, :pid, :email, :meta, :now1, :now2)',
                [
                    ':uid' => $userId,
                    ':p' => $provider,
                    ':pid' => $providerUserId,
                    ':email' => $email,
                    ':meta' => $encodedMeta,
                    ':now1' => $now,
                    ':now2' => $now,
                ]
            );
            if ($inserted > 0) {
                return true;
            }

            $existing = Database::one(
                'SELECT id, user_id FROM oauth_user_external_accounts
                  WHERE provider = :p AND provider_user_id = :pid FOR UPDATE',
                [':p' => $provider, ':pid' => $providerUserId]
            );
            if ($existing === null || (int) $existing['user_id'] !== $userId) {
                return false;
            }

            Database::update('oauth_user_external_accounts', [
                'account_email' => $email,
                'meta' => $encodedMeta,
                'updated_at' => $now,
            ], ['id' => (int) $existing['id']]);

            return true;
        });
    }

    public static function unlinkExternal(int $userId, string $provider): bool
    {
        return Database::execute(
            'DELETE FROM oauth_user_external_accounts WHERE user_id = :uid AND provider = :p',
            [':uid' => $userId, ':p' => $provider]
        ) > 0;
    }

    /** @return list<array<string, mixed>> */
    public static function externalAccounts(int $userId): array
    {
        return Database::all(
            'SELECT provider, provider_user_id, account_email, created_at, updated_at
             FROM oauth_user_external_accounts WHERE user_id = :uid ORDER BY provider ASC',
            [':uid' => $userId]
        );
    }

    public static function hasPassword(array $user): bool
    {
        return !empty($user['password_hash']);
    }

    /** Names that would be confusing or look like official accounts. */
    public const RESERVED_USERNAMES = [
        'admin', 'administrator', 'root', 'system', 'sysadmin', 'support',
        'moderator', 'mod', 'owner', 'staff', 'official', 'help', 'helpdesk',
        'security', 'abuse', 'postmaster', 'webmaster', 'hostmaster', 'noc',
        'mcsog', 'mcsogid', 'idp', 'oauth', 'sso', 'mail', 'noreply', 'no-reply',
        'null', 'undefined', 'anonymous', 'guest', 'test', 'api', 'www',
    ];

    public const USERNAME_MIN = 3;
    public const USERNAME_MAX = 32;

    /** The shape an auto-created account is named with before its owner renames it. */
    public const GENERATED_USERNAME_PATTERN = '/^u_\d+$/i';

    /**
     * Validate a user-chosen username. Returns an error code, or null when the
     * name is acceptable.
     *
     * Rules:
     *   - 3–32 characters from `A-Za-z0-9._-`
     *   - must start with a letter, so a name can never be confused with a raw
     *     QQ number (digits are how accounts are identified everywhere else)
     *   - the auto-generated `u_<digits>` shape is reserved
     *   - not in RESERVED_USERNAMES
     */
    public static function validateUsername(string $username): ?string
    {
        if ($username === '') {
            return 'missing_username';
        }
        if (strlen($username) < self::USERNAME_MIN || strlen($username) > self::USERNAME_MAX) {
            return 'username_length';
        }
        if (preg_match('/^[A-Za-z][A-Za-z0-9._-]*$/', $username) !== 1) {
            return 'username_format';
        }
        if (preg_match(self::GENERATED_USERNAME_PATTERN, $username) === 1) {
            return 'username_reserved';
        }
        if (in_array(strtolower($username), self::RESERVED_USERNAMES, true)) {
            return 'username_reserved';
        }
        return null;
    }

    /** Is the name free? Comparison is case-insensitive (matching the collation). */
    public static function isUsernameAvailable(string $username, int $exceptUserId = 0): bool
    {
        $row = Database::one('SELECT id FROM users WHERE username = :u', ['u' => $username]);
        return $row === null || (int) $row['id'] === $exceptUserId;
    }

    /** @return string 'ok' or an error code */
    public static function updateUsername(int $userId, string $username): string
    {
        $username = trim($username);
        $error = self::validateUsername($username);
        if ($error !== null) {
            return $error;
        }
        if (!self::isUsernameAvailable($username, $userId)) {
            return 'username_taken';
        }

        try {
            Database::update('users', [
                'username' => $username,
                'updated_at' => Clock::now(),
            ], ['id' => $userId]);
        } catch (\Throwable $e) {
            // Unique-index race.
            return 'username_taken';
        }
        return 'ok';
    }

    public static function uniqueUsername(string $base): string
    {
        $candidate = $base;
        $i = 1;
        while (Database::one('SELECT id FROM users WHERE username = :u', [':u' => $candidate]) !== null) {
            $candidate = $base . '_' . $i;
            $i++;
        }
        return $candidate;
    }

    /**
     * Validate and apply a self-service profile edit (nickname / bio / avatar /
     * contact address).
     *
     * The account page and the profile-completion form both end up here, so the
     * two can never disagree about what is valid; the callers only differ in how
     * they report the outcome.
     *
     * @param array<string, mixed> $user current row of the account being edited
     * @param array<string, mixed> $input nickname / bio / avatar_url / email
     * @return array{ok: bool, error?: string, status?: int, email?: string, email_verification_sent?: bool}
     */
    public static function applyProfileEdit(array $user, array $input): array
    {
        $userId = (int) $user['id'];
        $nickname = trim((string) ($input['nickname'] ?? ''));
        $bio = trim((string) ($input['bio'] ?? ''));
        $avatar = trim((string) ($input['avatar_url'] ?? ''));
        $email = trim((string) ($input['email'] ?? ''));

        if (mb_strlen($nickname) > 64) {
            return ['ok' => false, 'error' => 'nickname_too_long', 'status' => 422];
        }
        if (mb_strlen($bio) > 500) {
            return ['ok' => false, 'error' => 'bio_too_long', 'status' => 422];
        }
        if ($avatar !== '' && !filter_var($avatar, FILTER_VALIDATE_URL)) {
            return ['ok' => false, 'error' => 'invalid_avatar_url', 'status' => 422];
        }
        if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return ['ok' => false, 'error' => 'invalid_email', 'status' => 422];
        }

        $result = ['ok' => true];
        if ($email !== '' && strcasecmp($email, (string) $user['email']) !== 0) {
            // Addresses live in `user_emails`; `users.email` only mirrors the
            // primary row, and only a *confirmed* address may become primary.
            // A typed address therefore stays unconfirmed until the emailed
            // link is followed — otherwise anyone could claim somebody else's
            // address and be handed their identity by relying applications.
            //
            // `false`: this endpoint stores the address but never mails. Sending
            // is the explicit 「发送确认邮件」 action in the completion form, so
            // saving must not invalidate the link that action just mailed.
            $change = EmailRepository::setPrimaryAddress($userId, $email, false);
            if (($change['ok'] ?? false) !== true) {
                $error = (string) ($change['error'] ?? 'invalid_email');
                // "taken" is a conflict, not a malformed value.
                return ['ok' => false, 'error' => $error, 'status' => $error === 'email_taken' ? 409 : 422];
            }
            $result['email'] = strtolower($email);
            $result['email_verification_sent'] = false;
        }

        self::upsertProfile($userId, [
            'nickname' => $nickname === '' ? null : $nickname,
            'bio' => $bio === '' ? null : $bio,
            'avatar_url' => $avatar === '' ? null : $avatar,
        ]);
        return $result;
    }
}
