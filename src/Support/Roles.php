<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Roles.
 *
 *   user  |  admin
 *
 * The two account kinds are **strictly separated**:
 *
 *   - `user`  — a normal account. It owns its own OAuth applications; there is
 *               no separate "developer" account type (every user can build
 *               apps, and every app is still reviewed by an administrator).
 *   - `admin` — management only. Admins do not own applications, do not have a
 *               user center and never appear as the resource owner of a grant.
 */
final class Roles
{
    public const USER = 'user';
    public const ADMIN = 'admin';

    /**
     * Every role value that is an administrator.
     *
     * `isAdmin()` and `adminCount()` both use this list so the "last
     * administrator" guard stays consistent.
     */
    public const ADMIN_ROLES = [self::ADMIN];

    /** @var list<string> */
    public const ALL = [self::USER, self::ADMIN];

    /** Roles an administrator may assign. */
    public const ASSIGNABLE = [self::USER, self::ADMIN];

    public static function isAdmin(?string $role): bool
    {
        return in_array(strtolower(trim((string) $role)), self::ADMIN_ROLES, true);
    }

    /** Any non-admin account is a normal user account. */
    public static function isUser(?string $role): bool
    {
        return !self::isAdmin($role);
    }

    /**
     * May this role own and manage its own OAuth applications?
     *
     * Administrators are management-only, so only `user` accounts can.
     */
    public static function canDevelop(?string $role): bool
    {
        return self::isUser($role);
    }

    /**
     * Map any role value onto the two-tier model (`admin` or `user`).
     */
    public static function normalize(?string $role): string
    {
        return self::isAdmin($role) ? self::ADMIN : self::USER;
    }

    /** Number of administrators — used to prevent locking everyone out. */
    public static function adminCount(): int
    {
        $placeholders = [];
        $params = [':status' => 'active'];
        foreach (self::ADMIN_ROLES as $index => $role) {
            $key = ':role' . $index;
            $placeholders[] = $key;
            $params[$key] = $role;
        }
        // Only enabled administrators can sign in, so only they count towards
        // "is there still someone who can administer this installation?".
        $row = Database::one(
            'SELECT COUNT(*) AS c FROM users
             WHERE LOWER(TRIM(role)) IN (' . implode(', ', $placeholders) . ')
               AND status = :status',
            $params
        );
        return (int) ($row['c'] ?? 0);
    }
}
