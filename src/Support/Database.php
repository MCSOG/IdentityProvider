<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

use mysqli;
use mysqli_result;
use mysqli_stmt;

/**
 * Thin mysqli wrapper: every statement is a real server-side prepared statement
 * (mysqli has no emulation mode that could be left on by accident).
 *
 * The rest of the code base writes named placeholders (`:id`), which mysqli does
 * not accept, so `bindings()` rewrites them to `?` and picks the bound values in
 * the same pass.
 */
final class Database
{
    private static ?mysqli $link = null;
    private static int $txDepth = 0;

    public static function connection(): mysqli
    {
        if (self::$link instanceof mysqli) {
            return self::$link;
        }

        // Failures must be exceptions, never a silently returned false: every
        // caller here relies on that.
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

        $link = mysqli_init();
        // Numeric columns come back as int/float instead of strings.
        $link->options(MYSQLI_OPT_INT_AND_FLOAT_NATIVE, 1);
        $link->real_connect(
            Config::str('DB_HOST', '127.0.0.1'),
            Config::str('DB_USER'),
            Config::str('DB_PASS'),
            Config::str('DB_NAME', 'mcsog_idp'),
            (int) Config::str('DB_PORT', '3306')
        );
        $link->set_charset('utf8mb4');

        // The schema has columns that default to CURRENT_TIMESTAMP and `ON UPDATE
        // CURRENT_TIMESTAMP` clauses; MySQL evaluates those in the session zone,
        // so pin it instead of following the server's local time. (Everything
        // this application writes itself already comes from Clock, i.e. UTC.)
        try {
            $link->query("SET time_zone = '+00:00'");
        } catch (\Throwable $e) {
            // Some managed MySQL instances forbid it — never silent, because the
            // defaults would then be written in the server's local time.
            Logger::file('database_timezone', ['error' => $e->getMessage()]);
        }

        self::$link = $link;
        return self::$link;
    }

    /**
     * Prepare, bind and run one statement.
     *
     * @param array<string|int, mixed> $params
     */
    private static function stmt(string $sql, array $params): mysqli_stmt
    {
        [$sql, $values] = self::bindings($sql, $params);

        $statement = self::connection()->prepare($sql);
        if ($values !== []) {
            $types = '';
            foreach ($values as $value) {
                $types .= self::typeOf($value);
            }
            // mysqli takes values by reference; spreading an array passes its
            // elements as such.
            $statement->bind_param($types, ...$values);
        }
        $statement->execute();

        return $statement;
    }

    /** The single-character mysqli type for one bound value. */
    private static function typeOf(mixed $value): string
    {
        if (is_int($value) || is_bool($value)) {
            return 'i';
        }

        return is_float($value) ? 'd' : 's'; // strings, null, json_encode() output
    }

    /**
     * Rewrite the named placeholders a caller wrote into the `?` mysqli needs.
     *
     * The statement is walked once, so a colon inside a string literal, a quoted
     * identifier or a comment is copied through untouched: `'urn:ietf:params:…'`
     * is data, not a placeholder. Values are collected in the order the
     * placeholders appear (the same name may appear more than once); a name
     * without a value, or a value that is never used, is an exception rather than
     * a silently shifted binding.
     *
     * @param array<string|int, mixed> $params keys may be `:name` or `name`
     * @return array{0: string, 1: list<mixed>}
     */
    private static function bindings(string $sql, array $params): array
    {
        if ($params === []) {
            return [$sql, []];
        }

        // Callers key their values as `:name` or as `name`; normalise both to
        // the bare name. (Never `$params[':x'] ?? $params['x']`: `??` also falls
        // through when the value is present but NULL, which then reads a key that
        // does not exist and warns.)
        $bound = [];
        foreach ($params as $key => $value) {
            $bound[ltrim((string) $key, ':')] = $value;
        }

        $values = [];
        $used = [];
        $out = '';
        $length = strlen($sql);

        for ($i = 0; $i < $length; $i++) {
            $char = $sql[$i];

            // Quoted runs: string literals and backtick identifiers.
            if ($char === "'" || $char === '"' || $char === '`') {
                $out .= $char;
                for ($i++; $i < $length; $i++) {
                    $out .= $sql[$i];
                    if ($sql[$i] === '\\' && $char !== '`') {
                        $out .= $sql[$i + 1] ?? '';
                        $i++;
                        continue;
                    }
                    if ($sql[$i] === $char && ($sql[$i + 1] ?? '') !== $char) {
                        break;
                    }
                    if ($sql[$i] === $char) {
                        $out .= $sql[$i + 1]; // doubled quote: an escaped quote
                        $i++;
                    }
                }
                continue;
            }

            // Comments: `--` to the end of the line, and `/* … */`.
            if ($char === '-' && ($sql[$i + 1] ?? '') === '-') {
                $end = strpos($sql, "\n", $i);
                $end = $end === false ? $length : $end;
                $out .= substr($sql, $i, $end - $i);
                $i = $end - 1;
                continue;
            }
            if ($char === '/' && ($sql[$i + 1] ?? '') === '*') {
                $end = strpos($sql, '*/', $i + 2);
                $end = $end === false ? $length : $end + 2;
                $out .= substr($sql, $i, $end - $i);
                $i = $end - 1;
                continue;
            }

            if ($char !== ':') {
                $out .= $char;
                continue;
            }

            $name = '';
            for ($j = $i + 1; $j < $length && (ctype_alnum($sql[$j]) || $sql[$j] === '_'); $j++) {
                $name .= $sql[$j];
            }
            // A lone `:` or a name starting with a digit is not a placeholder.
            if ($name === '' || ctype_digit($name[0])) {
                $out .= $char;
                continue;
            }
            if (!array_key_exists($name, $bound)) {
                throw new \RuntimeException('No value bound for placeholder :' . $name);
            }

            $used[$name] = true;
            $values[] = $bound[$name];
            $out .= '?';
            $i += strlen($name);
        }

        foreach ($bound as $name => $value) {
            if (!isset($used[$name])) {
                throw new \RuntimeException('Unused bound value :' . $name . ' in: ' . $sql);
            }
        }

        return [$out, $values];
    }

    /**
     * @param array<string|int, mixed> $params
     * @return array<string, mixed>|null
     */
    public static function one(string $sql, array $params = []): ?array
    {
        $result = self::stmt($sql, $params)->get_result();
        $row = $result instanceof mysqli_result ? $result->fetch_assoc() : null;

        return is_array($row) ? $row : null;
    }

    /**
     * @param array<string|int, mixed> $params
     * @return list<array<string, mixed>>
     */
    public static function all(string $sql, array $params = []): array
    {
        $result = self::stmt($sql, $params)->get_result();
        if (!$result instanceof mysqli_result) {
            return [];
        }

        /** @var list<array<string, mixed>> $rows */
        $rows = $result->fetch_all(MYSQLI_ASSOC);

        return $rows;
    }

    /** @param array<string|int, mixed> $params */
    public static function execute(string $sql, array $params = []): int
    {
        return self::stmt($sql, $params)->affected_rows;
    }

    /** @param array<string, mixed> $data */
    public static function insert(string $table, array $data): int
    {
        $columns = array_keys($data);
        $placeholders = array_map(static fn (string $c): string => ':' . $c, $columns);
        $sql = sprintf(
            'INSERT INTO `%s` (`%s`) VALUES (%s)',
            $table,
            implode('`, `', $columns),
            implode(', ', $placeholders)
        );
        $params = [];
        foreach ($data as $key => $value) {
            $params[':' . $key] = $value;
        }
        self::execute($sql, $params);
        return (int) self::connection()->insert_id;
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, mixed> $where
     */
    public static function update(string $table, array $data, array $where): int
    {
        if ($data === []) {
            return 0;
        }
        $set = [];
        $params = [];
        foreach ($data as $key => $value) {
            $set[] = "`{$key}` = :set_{$key}";
            $params[':set_' . $key] = $value;
        }
        $cond = [];
        foreach ($where as $key => $value) {
            $cond[] = "`{$key}` = :where_{$key}";
            $params[':where_' . $key] = $value;
        }
        $sql = sprintf(
            'UPDATE `%s` SET %s WHERE %s',
            $table,
            implode(', ', $set),
            implode(' AND ', $cond)
        );
        return self::execute($sql, $params);
    }

    /** @param array<string, int|string|float|bool|null> $where */
    public static function delete(string $table, array $where): int
    {
        $cond = [];
        foreach (array_keys($where) as $key) {
            $cond[] = "`{$key}` = :{$key}";
        }
        $sql = sprintf('DELETE FROM `%s` WHERE %s', $table, implode(' AND ', $cond));
        return self::execute($sql, $where);
    }

    /**
     * Run a callback inside a database transaction (supports nesting safely).
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function transaction(callable $callback): mixed
    {
        $link = self::connection();
        $isOuter = self::$txDepth === 0;
        if ($isOuter) {
            $link->begin_transaction();
        }
        self::$txDepth++;
        try {
            $result = $callback();
            self::$txDepth--;
            if ($isOuter) {
                $link->commit();
            }
            return $result;
        } catch (\Throwable $e) {
            self::$txDepth--;
            if ($isOuter) {
                try {
                    $link->rollback();
                } catch (\Throwable) {
                    // Preserve the original exception.
                }
            }
            throw $e;
        }
    }
}
