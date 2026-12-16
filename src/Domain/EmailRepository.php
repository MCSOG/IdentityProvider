<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Mailer;

/**
 * Contact email addresses, GitHub-style.
 *
 * A user may bind several addresses; exactly one is primary. Only a verified
 * address can become primary, and `users.email` always mirrors the primary row
 * so the `email` scope, password recovery and every existing query keep working
 * against a single column.
 *
 * These are *contact* addresses, not mailboxes — mailboxes (real IMAP/SMTP
 * accounts) live in MailboxRepository and are administrator-owned.
 */
final class EmailRepository
{
    public const VERIFY_TTL = 86400;

    /** @return list<array<string, mixed>> */
    public static function forUser(int $userId): array
    {
        return Database::all(
            'SELECT id, email, is_primary, verified, verify_expires_at, created_at
             FROM user_emails WHERE user_id = :u
             ORDER BY is_primary DESC, verified DESC, id ASC',
            ['u' => $userId]
        );
    }

    /** A contact row that belongs to this account, or null. */
    public static function findOwned(int $id, int $userId): ?array
    {
        return Database::one(
            'SELECT * FROM user_emails WHERE id = :id AND user_id = :u',
            ['id' => $id, 'u' => $userId]
        );
    }

    /** Is this address taken by any account (contact list or primary column)? */
    public static function isTaken(string $email, int $exceptUserId = 0): bool
    {
        $email = strtolower(trim($email));
        $row = Database::one('SELECT user_id FROM user_emails WHERE email = :e', ['e' => $email]);
        if ($row !== null && (int) $row['user_id'] !== $exceptUserId) {
            return true;
        }
        $user = UserRepository::findByEmail($email);
        return $user !== null && (int) $user['id'] !== $exceptUserId;
    }

    /**
     * Does the account have a confirmed primary address?
     *
     * This is the same thing as "is `users.email` a usable email": only a
     * confirmed address may be primary, and only the primary row is mirrored into
     * `users.email`. Anything that wants to know whether a relying application
     * will actually receive an address has to ask this, not "is there a row".
     */
    public static function hasVerifiedPrimary(int $userId): bool
    {
        return Database::one(
            'SELECT id FROM user_emails WHERE user_id = :u AND is_primary = 1 AND verified = 1',
            ['u' => $userId]
        ) !== null;
    }

    /**
     * Bind an address to an account.
     *
     * A new address is always added unconfirmed; the caller sends the
     * confirmation link.
     *
     * @return array{ok: bool, error?: string, id?: int, token?: string, verified?: bool}
     */
    public static function add(int $userId, string $email): array
    {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return ['ok' => false, 'error' => 'invalid_email'];
        }

        // Somebody may have typed this address before and never confirmed it — a
        // typo of their own, or somebody claiming an address they do not own.
        // Such a claim is dead the moment its window closes, and dropping it here
        // is what keeps the address usable for its real owner.
        self::pruneUnconfirmed($email);

        if (self::isTaken($email, $userId)) {
            return ['ok' => false, 'error' => 'email_taken'];
        }

        $existing = Database::one(
            'SELECT * FROM user_emails WHERE user_id = :u AND email = :e',
            ['u' => $userId, 'e' => $email]
        );
        if ($existing !== null) {
            return ['ok' => false, 'error' => 'already_bound'];
        }

        $token = Crypto::token(24);
        $id = Database::insert('user_emails', [
            'user_id' => $userId,
            'email' => $email,
            'is_primary' => 0,
            'verified' => 0,
            'verify_token_hash' => Crypto::hash($token),
            'verify_expires_at' => Clock::at(time() + self::VERIFY_TTL),
            'created_at' => Clock::now(),
            'updated_at' => Clock::now(),
        ]);

        return ['ok' => true, 'id' => $id, 'verified' => false, 'token' => $token];
    }

    public static function verify(int $userId, string $token): bool
    {
        if ($token === '') {
            return false;
        }
        $tokenHash = Crypto::hash($token);
        $row = Database::one(
            'SELECT * FROM user_emails WHERE user_id = :u AND verify_token_hash = :h AND verified = 0',
            ['u' => $userId, 'h' => $tokenHash]
        );
        if ($row === null) {
            return false;
        }
        if ($row['verify_expires_at'] !== null && Clock::ts((string) $row['verify_expires_at']) < time()) {
            return false;
        }
        $affected = Database::execute(
            'UPDATE user_emails
             SET verified = 1, verify_token_hash = NULL, verify_expires_at = NULL, updated_at = :now
             WHERE id = :id AND user_id = :u AND verified = 0 AND verify_token_hash = :h',
            [
                'now' => Clock::now(),
                'id' => (int) $row['id'],
                'u' => $userId,
                'h' => $tokenHash,
            ]
        );
        if ($affected === 0) {
            return false;
        }

        // The first *confirmed* address becomes the primary one, so an account
        // gains an email address (mirrored into `users.email`) exactly when it
        // has been proven to belong to the user. Looking only at confirmed
        // primaries also repairs accounts that were linked before this rule.
        if (!self::hasVerifiedPrimary($userId)) {
            self::setPrimary($userId, (int) $row['id']);
        }

        return true;
    }

    /** Look a pending verification up without knowing the user (email link). */
    public static function findByToken(string $token): ?array
    {
        if ($token === '') {
            return null;
        }
        $row = Database::one(
            'SELECT * FROM user_emails WHERE verify_token_hash = :h AND verified = 0',
            ['h' => Crypto::hash($token)]
        );
        if ($row === null) {
            return null;
        }
        if ($row['verify_expires_at'] !== null && Clock::ts((string) $row['verify_expires_at']) < time()) {
            return null;
        }
        return $row;
    }

    public static function setPrimary(int $userId, int $id): bool
    {
        return (bool) Database::transaction(static function () use ($userId, $id): bool {
            Database::all('SELECT id FROM user_emails WHERE user_id = :u FOR UPDATE', ['u' => $userId]);

            $row = self::findOwned($id, $userId);
            if ($row === null || (int) $row['verified'] !== 1) {
                return false;
            }
            Database::execute('UPDATE user_emails SET is_primary = 0 WHERE user_id = :u', ['u' => $userId]);
            Database::update('user_emails', [
                'is_primary' => 1,
                'updated_at' => Clock::now(),
            ], ['id' => $id]);
            self::mirror($userId);
            return true;
        });
    }

    public static function remove(int $userId, int $id): string
    {
        return (string) Database::transaction(static function () use ($userId, $id): string {
            Database::all('SELECT id FROM user_emails WHERE user_id = :u FOR UPDATE', ['u' => $userId]);

            $row = self::findOwned($id, $userId);
            if ($row === null) {
                return 'not_found';
            }
            if ((int) $row['is_primary'] === 1) {
                // Keep at least one usable address on the account.
                $others = Database::all(
                    'SELECT id FROM user_emails WHERE user_id = :u AND id <> :id AND verified = 1 ORDER BY id ASC',
                    ['u' => $userId, 'id' => $id]
                );
                if ($others === []) {
                    return 'last_email';
                }
                Database::execute('UPDATE user_emails SET is_primary = 0 WHERE user_id = :u', ['u' => $userId]);
                Database::update('user_emails', [
                    'is_primary' => 1,
                    'updated_at' => Clock::now(),
                ], ['id' => (int) $others[0]['id']]);
            }
            Database::delete('user_emails', ['id' => $id]);
            self::mirror($userId);
            return 'ok';
        });
    }

    /**
     * Handle an address coming from the profile endpoints.
     *
     * A typed address is **never** trusted on the spot: it is stored as an
     * unverified contact address and only becomes the primary one — the address
     * mirrored into `users.email` / `users.email_verified` — once the emailed
     * link has been followed. Otherwise anybody could type somebody else's
     * address here and have this deployment hand it to every relying
     * application as a verified address, which is exactly how "sign in as that
     * other person" starts.
     *
     * `$sendNewLink = false` is for callers that *store* an address but do not
     * mail anything (the profile form — mailing is the explicit 「发送确认邮件」
     * action, see AccountController::sendVerificationEmail()).
     *
     * @return array{ok: bool, error?: string, id?: int, token?: string, verified?: bool}
     */
    public static function setPrimaryAddress(int $userId, string $email, bool $sendNewLink = true): array
    {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return ['ok' => false, 'error' => 'invalid_email'];
        }

        // A previous claim by *any* account that was never confirmed and whose
        // window has closed is released first (see add()).
        self::pruneUnconfirmed($email);

        if (self::isTaken($email, $userId)) {
            return ['ok' => false, 'error' => 'email_taken'];
        }

        $existing = Database::one(
            'SELECT * FROM user_emails WHERE user_id = :u AND email = :e',
            ['u' => $userId, 'e' => $email]
        );
        if ($existing !== null) {
            if ((int) $existing['verified'] === 1) {
                // Confirmed already, so it may become the primary address.
                self::setPrimary($userId, (int) $existing['id']);

                return [
                    'ok' => true,
                    'id' => (int) $existing['id'],
                    'verified' => true,
                    'token' => null,
                ];
            }

            if (!$sendNewLink) {
                // Nothing to mail, so leave the pending link alone. Re-issuing it
                // here would invalidate the link the user was just sent (the
                // completion form saves the address through this path).
                return [
                    'ok' => true,
                    'id' => (int) $existing['id'],
                    'verified' => false,
                    'token' => null,
                ];
            }

            // Still unconfirmed and a link was asked for: issue a fresh one so the
            // mail can be (re)sent, replacing the old link.
            return [
                'ok' => true,
                'id' => (int) $existing['id'],
                'verified' => false,
                'token' => self::reissueToken($userId, (int) $existing['id']),
            ];
        }

        // A brand new address takes exactly the same path as the account page's
        // "add address" form: stored unconfirmed, promoted only once the link is
        // followed (see verify()).
        $added = self::add($userId, $email);
        if (($added['ok'] ?? false) !== true || $sendNewLink) {
            return $added;
        }

        return ['ok' => true, 'id' => $added['id'], 'verified' => false, 'token' => null];
    }

    /**
     * Copy the primary address into `users.email` / `users.email_verified`.
     *
     * Only a confirmed address can be primary (see verify() and setPrimary()),
     * so `users.email` never carries an address the owner has not proven.
     */
    public static function mirror(int $userId): void
    {
        $primary = Database::one(
            'SELECT email, verified FROM user_emails WHERE user_id = :u AND is_primary = 1',
            ['u' => $userId]
        );
        Database::update('users', [
            'email' => $primary === null ? null : (string) $primary['email'],
            'email_verified' => $primary === null ? 0 : (int) $primary['verified'],
            'updated_at' => Clock::now(),
        ], ['id' => $userId]);
    }

    /**
     * Add an address that an external provider has already confirmed, and make
     * it the primary one.
     *
     * Only for addresses a provider asserted as verified
     * (`email_verified` from its userinfo endpoint) — never for something a user
     * typed in a form.
     */
    public static function addVerified(int $userId, string $email): ?int
    {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return null;
        }

        // The provider proved this address, so a stale unconfirmed claim on it is
        // worth nothing (see add()).
        self::pruneUnconfirmed($email);

        if (self::isTaken($email, $userId)) {
            return null;
        }

        $existing = Database::one(
            'SELECT * FROM user_emails WHERE user_id = :u AND email = :e',
            ['u' => $userId, 'e' => $email]
        );
        if ($existing !== null) {
            if ((int) $existing['verified'] !== 1) {
                Database::update('user_emails', [
                    'verified' => 1,
                    'verify_token_hash' => null,
                    'verify_expires_at' => null,
                    'updated_at' => Clock::now(),
                ], ['id' => (int) $existing['id']]);
            }
            self::setPrimary($userId, (int) $existing['id']);

            return (int) $existing['id'];
        }

        $id = Database::insert('user_emails', [
            'user_id' => $userId,
            'email' => $email,
            'is_primary' => 0,
            'verified' => 1,
            'verify_token_hash' => null,
            'verify_expires_at' => null,
            'created_at' => Clock::now(),
            'updated_at' => Clock::now(),
        ]);
        self::setPrimary($userId, $id);

        return $id;
    }

    /**
     * Drop unconfirmed addresses whose confirmation window has closed.
     *
     * An unconfirmed row is invisible to every consumer: it is never primary, so
     * it is never mirrored into `users.email` and never shows up in a token, a
     * userinfo response or an introspection payload. What it does do is occupy
     * the row in `user_emails`, where `email` is unique — so an address that was
     * typed once and abandoned would keep its real owner from ever adding it.
     * This is what undoes that: the claim is deleted (never resurrected), and the
     * caller goes through the ordinary "add" path if the address is free again.
     *
     * `Maintenance` runs the same predicate in batches, for accounts nobody ever
     * opens again; this is the on-demand version — free one address, or tidy up
     * one account's list before showing it.
     *
     * Rows the migration created are deliberately out of reach: they carry
     * `is_primary = 1` and no window at all, because they are the address
     * `users.email` mirrors (see `MIGRATION.md` 附录 A for those).
     *
     * @param string|null $email only this address, whoever claimed it
     * @param int|null $userId only this account
     * @return int rows deleted
     */
    public static function pruneUnconfirmed(?string $email = null, ?int $userId = null): int
    {
        $sql = 'DELETE FROM user_emails
                WHERE verified = 0
                  AND is_primary = 0
                  AND verify_expires_at IS NOT NULL
                  AND verify_expires_at < :now';
        $params = ['now' => Clock::at(time())];

        if ($email !== null) {
            $sql .= ' AND email = :e';
            $params['e'] = strtolower(trim($email));
        }
        if ($userId !== null) {
            $sql .= ' AND user_id = :u';
            $params['u'] = $userId;
        }

        return Database::execute($sql, $params);
    }

    /**
     * Mint a fresh confirmation link for one of this account's addresses.
     *
     * Re-sending is the same operation as adding the address the first time: a
     * new token and a new window, replacing whatever was there before. Returns
     * null when the address is not this account's, or is already confirmed.
     */
    public static function reissueToken(int $userId, int $id): ?string
    {
        $row = self::findOwned($id, $userId);
        if ($row === null || (int) $row['verified'] === 1) {
            return null;
        }

        $token = Crypto::token(24);
        Database::update('user_emails', [
            'verify_token_hash' => Crypto::hash($token),
            'verify_expires_at' => Clock::at(time() + self::VERIFY_TTL),
            'updated_at' => Clock::now(),
        ], ['id' => $id]);

        return $token;
    }

    /** Send the "confirm this address" mail. Returns false when no mailer is set. */
    public static function sendVerification(string $email, string $token, string $username): bool
    {
        $link = rtrim(Config::str('APP_URL', ''), '/') . '/account/emails/verify?token=' . rawurlencode($token);
        $appName = Config::str('APP_NAME');
        $hours = (int) round(self::VERIFY_TTL / 3600);
        return Mailer::send(
            $email,
            'Confirm your email address for ' . $appName,
            "Add {$email} to your {$appName} account ({$username}).\n\n"
            . "Open this link to confirm the address (valid for {$hours} hours):\n"
            . $link . "\n\n"
            . "If you did not request this, you can ignore this message.\n"
        );
    }
}
