<?php
/**
 * MCSOG IdP — front controller.
 *
 * Every request enters here. Static assets under /assets are streamed directly.
 */

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Http\Router;
use Mcsog\Idp\Support\Config;

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

// ---------------------------------------------------------------------------
// Installer redirect (only while the app is not yet configured).
// ---------------------------------------------------------------------------
if (!Config::isInstalled()) {
    if ($uri === '/install.php') {
        require __DIR__ . '/install.php';
        return;
    }
    Response::redirect('/install.php');
    return;
}

// ---------------------------------------------------------------------------
// Static assets (also served directly by the web server when configured).
// ---------------------------------------------------------------------------
if (preg_match('#^/assets/(.+)$#', $uri, $m) === 1) {
    $assetsDir = realpath(__DIR__ . '/assets');
    $path = __DIR__ . '/assets/' . $m[1];
    $real = realpath($path);
    if (
        $assetsDir !== false
        && $real !== false
        && str_starts_with($real, rtrim($assetsDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
        && is_file($real)
    ) {
        $ext = strtolower(pathinfo($real, PATHINFO_EXTENSION));
        $types = ['css' => 'text/css', 'js' => 'application/javascript', 'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'svg' => 'image/svg+xml', 'ico' => 'image/x-icon', 'webp' => 'image/webp', 'woff2' => 'font/woff2'];
        header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
        header('Cache-Control: public, max-age=86400');
        readfile($real);
        return;
    }
    http_response_code(404);
    return;
}

// ---------------------------------------------------------------------------
// Session + routing
// ---------------------------------------------------------------------------
\Mcsog\Idp\Domain\SessionManager::start();
// Opportunistic janitor: ends expired sessions, revokes their tokens and
// notifies relying parties (runs at most once every SESSION_SWEEP_INTERVAL s).
\Mcsog\Idp\Domain\SessionManager::sweep();
// Second janitor for the tables that only ever grow: expired codes, login
// requests, device grants, nonces and stale rate-limit counters.
\Mcsog\Idp\Support\Maintenance::sweep();

$router = new Router();
require __DIR__ . '/../src/routes.php';

$request = new Request();

// CORS for the browser-facing OAuth endpoints (and the public discovery
// documents). A preflight is answered here, before the router sees it.
if (\Mcsog\Idp\Support\Cors::handle($request)) {
    return;
}

// Lightweight request/response audit for API-style routes.
//
// Only non-sensitive metadata is recorded. Query values and response bodies are
// deliberately NEVER written to disk: those routes carry access tokens, refresh
// tokens, device codes, poll secrets, SSO tickets and mail-export hashes, and
// the log files are plain text on disk.
if (preg_match('#^/(oauth|oidc|headless|\.well-known|device)#', $uri) === 1) {
    \Mcsog\Idp\Support\Logger::file('request', [
        'route' => $uri,
        'method' => $request->method(),
        'query_keys' => array_keys($_GET),
        'content_type' => $_SERVER['CONTENT_TYPE'] ?? null,
    ]);
    ob_start();
    try {
        $router->dispatch($request);
    } finally {
        $body = ob_get_clean();
        if ($body !== false) {
            \Mcsog\Idp\Support\Logger::file('response', [
                'route' => $uri,
                'status' => http_response_code(),
                'bytes' => strlen($body),
            ]);
            echo $body;
        }
    }
    return;
}

$router->dispatch($request);
