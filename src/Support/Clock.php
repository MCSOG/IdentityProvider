<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Time helpers.
 *
 * All timestamps written to the database use gmdate() (UTC). MySQL DATETIME
 * columns have no timezone, so when reading them back we must parse them as UTC
 * explicitly — otherwise a non-UTC `APP_TIMEZONE` shifts every expiry check.
 */
final class Clock
{
    /** Current UTC time as a MySQL DATETIME string. */
    public static function now(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    /** Convert a unix timestamp to a MySQL DATETIME string (UTC). */
    public static function at(int $timestamp): string
    {
        return gmdate('Y-m-d H:i:s', $timestamp);
    }

    /**
     * Parse a database datetime (always written as UTC by now()/at()) into a
     * unix timestamp. 0 for empty and unparsable values, which callers read as
     * "unset". The zone is appended so a stray non-UTC `APP_TIMEZONE` cannot
     * shift the value — the same idiom `Logger` uses for `window_start`.
     */
    public static function ts(?string $value): int
    {
        $value = trim((string) $value);
        if ($value === '') {
            return 0;
        }
        if (ctype_digit($value)) {
            return (int) $value;
        }
        $ts = strtotime($value . ' UTC');
        return $ts === false ? 0 : $ts;
    }
}
