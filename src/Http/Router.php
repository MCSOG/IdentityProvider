<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http;

/**
 * Tiny path router: `{param}` placeholders, first match wins.
 *
 * The first match wins, so a literal path must be registered before a
 * placeholder one that could also match it (`/auth/providers` before
 * `/auth/{provider}`).
 */
final class Router
{
    /** @var array<int, array{method: string, regex: string, handler: callable}> */
    private array $routes = [];

    public function get(string $path, callable $handler): void
    {
        $this->add('GET', $path, $handler);
    }

    public function post(string $path, callable $handler): void
    {
        $this->add('POST', $path, $handler);
    }

    public function any(string $path, callable $handler): void
    {
        $this->add('ANY', $path, $handler);
    }

    private function add(string $method, string $path, callable $handler): void
    {
        // Only {param} is special; everything else in a path is a literal, so it
        // is quoted — otherwise `/jwks.json` would match `/jwksXjson` too.
        $path = rtrim($path, '/');
        if ($path === '') {
            $path = '/';
        }

        $pattern = '';
        $offset = 0;
        $matched = preg_match_all('#\{([a-zA-Z_][a-zA-Z0-9_]*)\}#', $path, $placeholders, PREG_OFFSET_CAPTURE);
        if ($matched !== false && $matched > 0) {
            foreach ($placeholders[0] as $index => $placeholder) {
                $pattern .= preg_quote(substr($path, $offset, $placeholder[1] - $offset), '#');
                $pattern .= '(?P<' . $placeholders[1][$index][0] . '>[^/]+)';
                $offset = $placeholder[1] + strlen($placeholder[0]);
            }
        }
        $pattern .= preg_quote(substr($path, $offset), '#');

        $this->routes[] = [
            'method' => $method,
            'regex' => '#^' . $pattern . '$#',
            'handler' => $handler,
        ];
    }

    public function dispatch(Request $request): void
    {
        $method = $request->method();
        $path = rtrim($request->path(), '/');
        if ($path === '') {
            $path = '/';
        }

        $allowedMethods = [];

        foreach ($this->routes as $route) {
            if (preg_match($route['regex'], $path, $matches) !== 1) {
                continue;
            }
            if ($route['method'] === 'ANY' || $route['method'] === $method) {
                $params = [];
                foreach ($matches as $key => $value) {
                    if (is_string($key)) {
                        $params[$key] = $value;
                    }
                }
                $request->setParams($params);
                ($route['handler'])($request);
                return;
            }
            if (!in_array($route['method'], $allowedMethods, true)) {
                $allowedMethods[] = $route['method'];
            }
        }

        if ($allowedMethods !== []) {
            header('Allow: ' . implode(', ', $allowedMethods));
            \Mcsog\Idp\Http\Response::oauthError('method_not_allowed', 'The HTTP method is not allowed for this route.', 405);
            return;
        }

        \Mcsog\Idp\Http\Response::oauthError('not_found', 'The requested route does not exist.', 404);
    }
}
