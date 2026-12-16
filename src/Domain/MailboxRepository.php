<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Database;

/**
 * Mailboxes assigned to an IdP account, plus the app passwords a user can mint
 * for IMAP/SMTP clients.
 *
 * Mailboxes are the **mail system inventory** and are entirely
 * administrator-owned:
 *
 *   - an administrator creates domains and mailboxes and **assigns** one to an
 *     account; assignment is what makes it usable at all
 *   - an assigned mailbox is the only kind that can hold an app password, and
 *     the only kind offered when an application asks to sign in to mail
 *   - it has **no `primary`**: the address is picked on the consent page each
 *     time, so a single account can drive several mailboxes
 *
 * The user's *own* addresses are a different thing and live in
 * {@see EmailRepository} (`user_emails`): those are contact addresses used by the
 * `email` scope and password recovery, and are what a user adds for themselves.
 * Because the two live in different tables, the same address may legitimately be
 * both. There is deliberately no way for a user to claim a mailbox here.
 *
 * App passwords are stored exactly the way Dovecot expects them, i.e.
 * `{BLF-CRYPT}$2y$…` (bcrypt), so no custom Dovecot plugin is needed — a plain
 * `passdb sql` can verify them.
 */
final class MailboxRepository
{
    public const HASH_SCHEME = '{BLF-CRYPT}';

    // -----------------------------------------------------------------------
    // Domains
    // -----------------------------------------------------------------------

    /** @return list<array<string, mixed>> */
    public static function domains(): array
    {
        return Database::all('SELECT * FROM mail_domains ORDER BY domain ASC');
    }

    /** Deliveries are only offered for domains with allow_app_password = 1. */
    public static function domainAllowsAppPassword(string $domain): bool
    {
        $row = Database::one(
            'SELECT allow_app_password FROM mail_domains WHERE domain = :d AND active = 1',
            ['d' => strtolower($domain)]
        );
        return $row !== null && (int) $row['allow_app_password'] === 1;
    }

    public static function setDomainAppPasswords(string $domain, bool $allow): bool
    {
        $domain = strtolower(trim($domain));
        $existing = Database::one('SELECT id FROM mail_domains WHERE domain = :d', ['d' => $domain]);
        if ($existing === null) {
            return false;
        }
        Database::execute(
            'UPDATE mail_domains SET allow_app_password = :a WHERE domain = :d',
            ['a' => $allow ? 1 : 0, 'd' => $domain]
        );
        return true;
    }

    public static function addDomain(string $domain, bool $allowAppPassword = true): ?int
    {
        $domain = strtolower(trim($domain));
        if ($domain === '' || !preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/', $domain)) {
            return null;
        }
        $existing = Database::one('SELECT id FROM mail_domains WHERE domain = :d', ['d' => $domain]);
        if ($existing !== null) {
            return (int) $existing['id'];
        }
        return Database::insert('mail_domains', [
            'domain' => $domain,
            'active' => 1,
            'allow_app_password' => $allowAppPassword ? 1 : 0,
            'created_at' => Clock::now(),
        ]);
    }

    // -----------------------------------------------------------------------
    // Mailboxes
    // -----------------------------------------------------------------------

    /** @return array<string, mixed>|null */
    public static function find(int $id): ?array
    {
        return Database::one('SELECT * FROM mailboxes WHERE id = :id', ['id' => $id]);
    }

    /** @return array<string, mixed>|null */
    public static function findByAddress(string $address): ?array
    {
        return Database::one('SELECT * FROM mailboxes WHERE address = :a', ['a' => strtolower(trim($address))]);
    }

    /**
     * The mailboxes an administrator has assigned to this account.
     *
     * This is the account's whole mailbox list: mailboxes exist only because an
     * administrator created and assigned them. The user's own addresses are a
     * different thing entirely — see {@see EmailRepository} (contact addresses,
     * used by the `email` scope and password recovery).
     *
     * @return list<array<string, mixed>>
     */
    public static function forUser(int $userId): array
    {
        return Database::all(
            'SELECT * FROM mailboxes WHERE user_id = :u ORDER BY address ASC',
            ['u' => $userId]
        );
    }

    /**
     * The address a `mail` scope grant falls back to when the user did not pick
     * one.
     *
     * There is no "primary" among mailboxes — the consent page is where the
     * address is chosen — so this is simply the first one, kept deterministic by
     * insertion order.
     */
    public static function firstAddress(int $userId): ?string
    {
        $row = Database::one(
            'SELECT address FROM mailboxes WHERE user_id = :u ORDER BY id ASC LIMIT 1',
            ['u' => $userId]
        );
        return $row === null ? null : (string) $row['address'];
    }

    /** Every mailbox with its owner and app-password count (admin view). */
    public static function allWithOwner(): array
    {
        return Database::all(
            'SELECT m.*, u.username AS owner_username, d.allow_app_password,
                    (SELECT COUNT(*) FROM mail_app_passwords p WHERE p.mailbox_id = m.id AND p.revoked = 0) AS app_passwords
             FROM mailboxes m
             LEFT JOIN users u ON u.id = m.user_id
             LEFT JOIN mail_domains d ON d.domain = m.domain
             ORDER BY m.address ASC'
        );
    }

    /**
     * Add a mailbox to the mail system inventory and give it an owner
     * (administrator action).
     *
     * A mailbox always belongs to an account, so the owner is part of creation
     * rather than a follow-up step — an ownerless mailbox could neither hold an
     * app password nor be signed in to.
     */
    public static function create(string $address, ?string $name, int $userId): ?int
    {
        $address = strtolower(trim($address));
        if (!filter_var($address, FILTER_VALIDATE_EMAIL)) {
            return null;
        }
        if (self::findByAddress($address) !== null) {
            return null;
        }
        [$local, $domain] = explode('@', $address, 2);
        self::addDomain($domain);
        return Database::insert('mailboxes', [
            'address' => $address,
            'local_part' => $local,
            'domain' => $domain,
            'name' => $name,
            'user_id' => $userId,
            'admin_assigned' => 1,
            'active' => 1,
            'created_at' => Clock::now(),
            'updated_at' => Clock::now(),
        ]);
    }

    public static function delete(int $id): bool
    {
        Database::execute('DELETE FROM mail_app_passwords WHERE mailbox_id = :id', ['id' => $id]);
        return Database::delete('mailboxes', ['id' => $id]) > 0;
    }

    /**
     * Does this active user currently own this active mailbox (on an active domain)?
     */
    public static function ownsActiveMailbox(int $userId, string $address): bool
    {
        $address = strtolower(trim($address));
        if ($userId <= 0 || $address === '') {
            return false;
        }
        return Database::one(
            "SELECT m.id
             FROM mailboxes m
             INNER JOIN users u ON u.id = m.user_id
             INNER JOIN mail_domains d ON d.domain = m.domain
             WHERE m.address = :a
               AND m.user_id = :u
               AND m.active = 1
               AND u.status = 'active'
               AND d.active = 1",
            ['a' => $address, 'u' => $userId]
        ) !== null;
    }

    /**
     * Does this user have at least one active assigned mailbox (on an active domain)?
     */
    public static function hasActiveMailbox(int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }
        return Database::one(
            'SELECT m.id
             FROM mailboxes m
             INNER JOIN mail_domains d ON d.domain = m.domain
             WHERE m.user_id = :u
               AND m.active = 1
               AND d.active = 1
             LIMIT 1',
            ['u' => $userId]
        ) !== null;
    }

    /**
     * Assign a mailbox to an account (administrator action).
     *
     * A mailbox always belongs to exactly one account — there is no ownerless
     * state to fall back to, because an ownerless mailbox could neither hold an
     * app password nor be signed in to. Assigning one that already belongs to a
     * different account **moves** it: the previous owner's app passwords, OAuth
     * tokens and unused authorization codes bound to that mailbox are revoked
     * so nothing usable is left behind.
     */
    public static function assign(int $mailboxId, int $userId): string
    {
        return (string) Database::transaction(static function () use ($mailboxId, $userId): string {
            $mailbox = Database::one('SELECT * FROM mailboxes WHERE id = :id FOR UPDATE', ['id' => $mailboxId]);
            if ($mailbox === null) {
                return 'not_found';
            }
            if ((int) $mailbox['active'] !== 1) {
                return 'inactive';
            }

            $currentOwner = $mailbox['user_id'] === null ? null : (int) $mailbox['user_id'];
            if ($currentOwner === $userId) {
                return 'ok';
            }
            if ($currentOwner !== null) {
                self::revokeAllAppPasswords($mailboxId);
                $address = (string) $mailbox['address'];
                Database::execute(
                    'UPDATE oauth_access_tokens SET revoked = 1 WHERE mail_address = :a AND revoked = 0',
                    ['a' => $address]
                );
                Database::execute(
                    'UPDATE oauth_refresh_tokens SET revoked = 1 WHERE mail_address = :a AND revoked = 0',
                    ['a' => $address]
                );
                Database::execute(
                    'DELETE FROM oauth_codes WHERE mail_address = :a AND used = 0',
                    ['a' => $address]
                );
            }

            Database::update('mailboxes', [
                'user_id' => $userId,
                'admin_assigned' => 1,
                'updated_at' => Clock::now(),
            ], ['id' => $mailboxId]);

            return 'ok';
        });
    }

    // -----------------------------------------------------------------------
    // App passwords
    // -----------------------------------------------------------------------

    /**
     * Create an app password. Returns the plaintext exactly once.
     *
     * Only mailboxes an administrator assigned, on a domain that enabled app
     * passwords, are eligible. Serialised against `assign()` via row lock.
     *
     * @return array{password: string, id: int}|null
     */
    public static function createAppPassword(int $mailboxId, int $userId, string $label, ?int $ttlDays = null): ?array
    {
        return Database::transaction(static function () use ($mailboxId, $userId, $label, $ttlDays): ?array {
            $mailbox = Database::one('SELECT * FROM mailboxes WHERE id = :id FOR UPDATE', ['id' => $mailboxId]);
            if (self::appPasswordBlockerForRow($mailbox, $userId) !== null) {
                return null;
            }

            $plain = self::generateAppPassword();
            $id = Database::insert('mail_app_passwords', [
                'mailbox_id' => $mailboxId,
                'user_id' => $userId,
                'label' => $label === '' ? 'App password' : mb_substr($label, 0, 64),
                'password_hash' => self::hashAppPassword($plain),
                'last_used_at' => null,
                'expires_at' => $ttlDays !== null && $ttlDays > 0
                    ? Clock::at(time() + $ttlDays * 86400)
                    : null,
                'revoked' => 0,
                'created_at' => Clock::now(),
            ]);

            return ['password' => $plain, 'id' => $id];
        });
    }

    /** @return list<array<string, mixed>> */
    public static function appPasswords(int $userId): array
    {
        return Database::all(
            'SELECT p.id, p.mailbox_id, p.label, p.last_used_at, p.expires_at, p.revoked, p.created_at, m.address
             FROM mail_app_passwords p
             INNER JOIN mailboxes m ON m.id = p.mailbox_id
             WHERE p.user_id = :u
             ORDER BY p.id DESC',
            ['u' => $userId]
        );
    }

    public static function revokeAppPassword(int $id, int $userId): bool
    {
        return Database::execute(
            'UPDATE mail_app_passwords SET revoked = 1 WHERE id = :id AND user_id = :u',
            ['id' => $id, 'u' => $userId]
        ) > 0;
    }

    public static function revokeAllAppPasswords(int $mailboxId): int
    {
        return Database::execute('UPDATE mail_app_passwords SET revoked = 1 WHERE mailbox_id = :m', ['m' => $mailboxId]);
    }

    /**
     * Verify an app password — the same check a remote Dovecot performs through
     * the HTTP auth endpoint.
     *
     * The mailbox must be active, administrator-assigned, and on a domain that
     * enables app passwords, otherwise the password is rejected regardless of
     * the hash.
     */
    public static function verifyAppPassword(string $address, string $password): bool
    {
        $rows = Database::all(
            "SELECT p.id, p.password_hash, p.expires_at, p.revoked
             FROM mail_app_passwords p
             INNER JOIN mailboxes m ON m.id = p.mailbox_id
             INNER JOIN users u ON u.id = m.user_id
             INNER JOIN mail_domains d ON d.domain = m.domain
             WHERE m.address = :a
               AND p.user_id = m.user_id
               AND u.status = 'active'
               AND m.active = 1
               AND m.admin_assigned = 1
               AND d.active = 1
               AND d.allow_app_password = 1",
            ['a' => strtolower(trim($address))]
        );

        foreach ($rows as $row) {
            if ((int) $row['revoked'] === 1) {
                continue;
            }
            if ($row['expires_at'] !== null && strtotime((string) $row['expires_at'] . ' UTC') < time()) {
                continue;
            }
            if (password_verify($password, self::stripScheme((string) $row['password_hash']))) {
                Database::update('mail_app_passwords', ['last_used_at' => Clock::now()], ['id' => (int) $row['id']]);
                return true;
            }
        }
        return false;
    }

    /**
     * Everything a remote Dovecot needs for a userdb lookup.
     *
     * @return array<string, mixed>|null
     */
    public static function authInfo(string $address): ?array
    {
        $mailbox = Database::one(
            'SELECT m.*, d.allow_app_password
             FROM mailboxes m
             INNER JOIN mail_domains d ON d.domain = m.domain
             WHERE m.address = :a AND m.active = 1 AND d.active = 1',
            ['a' => strtolower(trim($address))]
        );
        if ($mailbox === null) {
            return null;
        }

        $template = Config::str('MAIL_HOME_TEMPLATE', '/var/mail/vhosts/%d/%n');
        $home = str_replace(
            ['%d', '%n', '%u'],
            [(string) $mailbox['domain'], (string) $mailbox['local_part'], (string) $mailbox['address']],
            $template
        );

        return [
            'address' => (string) $mailbox['address'],
            'domain' => (string) $mailbox['domain'],
            'home' => $home,
            'uid' => Config::int('MAIL_UID', 5000),
            'gid' => Config::int('MAIL_GID', 5000),
            'quota_mb' => $mailbox['quota_mb'] === null ? null : (int) $mailbox['quota_mb'],
            'admin_assigned' => (int) $mailbox['admin_assigned'] === 1,
            'allow_app_password' => (int) $mailbox['allow_app_password'] === 1,
        ];
    }

    /**
     * App-password hashes for the `passwd-file` sync fallback. The password
     * column is exactly what Dovecot stores/verifies ({BLF-CRYPT}$2y$…).
     *
     * @return list<array{user: string, password: string, home: string, uid: int, gid: int}>
     */
    public static function exportForSync(): array
    {
        $rows = Database::all(
            "SELECT p.password_hash, m.address
             FROM mail_app_passwords p
             INNER JOIN mailboxes m ON m.id = p.mailbox_id
             INNER JOIN users u ON u.id = m.user_id
             INNER JOIN mail_domains d ON d.domain = m.domain
             WHERE p.revoked = 0
               AND p.user_id = m.user_id
               AND u.status = 'active'
               AND m.active = 1
               AND m.admin_assigned = 1
               AND d.active = 1
               AND d.allow_app_password = 1
               AND (p.expires_at IS NULL OR p.expires_at > :now)",
            ['now' => Clock::now()]
        );

        $template = Config::str('MAIL_HOME_TEMPLATE', '/var/mail/vhosts/%d/%n');
        $uid = Config::int('MAIL_UID', 5000);
        $gid = Config::int('MAIL_GID', 5000);

        $items = [];
        foreach ($rows as $row) {
            $address = (string) $row['address'];
            [$local, $domain] = array_pad(explode('@', $address, 2), 2, '');
            $items[] = [
                'user' => $address,
                'password' => (string) $row['password_hash'],
                'home' => str_replace(['%d', '%n', '%u'], [$domain, $local, $address], $template),
                'uid' => $uid,
                'gid' => $gid,
            ];
        }
        return $items;
    }

    /** Can this account mint an app password for at least one of its mailboxes? */
    public static function canCreateAppPassword(int $userId): bool
    {
        foreach (self::forUser($userId) as $mailbox) {
            if (self::appPasswordBlocker((int) $mailbox['id'], $userId) === null) {
                return true;
            }
        }
        return false;
    }

    /**
     * Why may this mailbox not have app passwords? null = allowed.
     */
    public static function appPasswordBlocker(int $mailboxId, int $userId): ?string
    {
        return self::appPasswordBlockerForRow(self::find($mailboxId), $userId);
    }

    /** @param array<string, mixed>|null $mailbox */
    private static function appPasswordBlockerForRow(?array $mailbox, int $userId): ?string
    {
        if ($mailbox === null || (int) $mailbox['user_id'] !== $userId) {
            return 'not_assigned';
        }
        if ((int) $mailbox['active'] !== 1) {
            return 'inactive';
        }
        // Only mailboxes an administrator assigned may have app passwords.
        if ((int) $mailbox['admin_assigned'] !== 1) {
            return 'not_admin_assigned';
        }
        // ...and only on domains that explicitly allow them.
        if (!self::domainAllowsAppPassword((string) $mailbox['domain'])) {
            return 'domain_app_password_disabled';
        }
        return null;
    }

    public static function hashAppPassword(string $plain): string
    {
        $cost = max(4, min(15, Config::int('MAIL_BCRYPT_COST', 12)));
        return self::HASH_SCHEME . password_hash($plain, PASSWORD_BCRYPT, ['cost' => $cost]);
    }

    private static function stripScheme(string $hash): string
    {
        if (str_starts_with($hash, self::HASH_SCHEME)) {
            return substr($hash, strlen(self::HASH_SCHEME));
        }
        return $hash;
    }

    private static function generateAppPassword(): string
    {
        // 4 groups of 4 from an unambiguous alphabet: easy to type on a phone.
        $alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
        $groups = [];
        for ($g = 0; $g < 4; $g++) {
            $part = '';
            for ($i = 0; $i < 4; $i++) {
                $part .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            }
            $groups[] = $part;
        }
        return implode('-', $groups);
    }
}
