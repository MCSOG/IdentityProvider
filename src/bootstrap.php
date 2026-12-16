<?php
/**
 * MCSOG IdP — unified bootstrap.
 *
 * Loads configuration, registers a PSR-4 style autoloader for the
 * Mcsog\Idp namespace and prepares error handling.
 */

declare(strict_types=1);

if (!defined('IDP_ROOT')) {
    define('IDP_ROOT', dirname(__DIR__));
}

if (!defined('IDP_START')) {
    define('IDP_START', microtime(true));
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'Mcsog\\Idp\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file = IDP_ROOT . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

require_once IDP_ROOT . '/src/Support/Config.php';
require_once IDP_ROOT . '/src/Support/helpers.php';

\Mcsog\Idp\Support\Config::load();

$debug = \Mcsog\Idp\Support\Config::bool('APP_DEBUG', false);
error_reporting($debug ? E_ALL : E_ALL & ~E_DEPRECATED & ~E_NOTICE);
ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');

$logDir = \Mcsog\Idp\Support\Config::get('LOG_DIR', IDP_ROOT . '/storage/logs');
if (is_string($logDir) && !is_dir($logDir)) {
    @mkdir($logDir, 0775, true);
}
ini_set('error_log', rtrim((string) $logDir, '/\\') . '/php-error.log');

date_default_timezone_set((string) \Mcsog\Idp\Support\Config::get('APP_TIMEZONE', 'UTC'));

// Refuse to run on a PHP that is missing what this application needs (mysqli,
// mbstring, openssl, Argon2id). Without this the first symptom is something
// like "Call to undefined function Mcsog\Idp\Support\mysqli_report()", which
// blames the call rather than the PHP build.
\Mcsog\Idp\Support\Requirements::verify();

set_exception_handler(static function (\Throwable $e) use ($debug): void {
    \Mcsog\Idp\Support\Logger::file('exception', [
        'message' => $e->getMessage(),
        'file' => $e->getFile(),
        'line' => $e->getLine(),
        'trace' => $debug ? $e->getTraceAsString() : null,
    ]);

    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode([
        'error' => 'server_error',
        'error_description' => $debug ? $e->getMessage() : 'internal_error',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
});
