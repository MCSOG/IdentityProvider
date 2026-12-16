<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http;

use Mcsog\Idp\Support\Logger;

final class Request
{
    /** @var array<string, string> */
    private array $params = [];

    private ?string $rawBody = null;

    /** @var array<string, mixed>|null */
    private ?array $jsonCache = null;

    public function method(): string
    {
        return strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    }

    public function path(): string
    {
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $path = parse_url($uri, PHP_URL_PATH);
        return is_string($path) && $path !== '' ? $path : '/';
    }

    public function isAjax(): bool
    {
        $requestedWith = $_SERVER['HTTP_X_REQUESTED_WITH'] ?? '';
        $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        return strtolower($requestedWith) === 'xmlhttprequest'
            || str_contains($accept, 'application/json')
            || str_contains($contentType, 'application/json');
    }

    /** @param array<string, string> $params */
    public function setParams(array $params): void
    {
        $this->params = $params;
    }

    public function param(string $key, ?string $default = null): ?string
    {
        return $this->params[$key] ?? $default;
    }

    public function query(string $key, ?string $default = null): ?string
    {
        $value = $_GET[$key] ?? null;
        return is_string($value) ? $value : $default;
    }

    public function post(string $key, ?string $default = null): ?string
    {
        $value = $_POST[$key] ?? null;
        return is_string($value) ? $value : $default;
    }

    public function header(string $key, ?string $default = null): ?string
    {
        $name = 'HTTP_' . strtoupper(str_replace('-', '_', $key));
        if (isset($_SERVER[$name])) {
            return (string) $_SERVER[$name];
        }
        if (strcasecmp($key, 'Content-Type') === 0 && isset($_SERVER['CONTENT_TYPE'])) {
            return (string) $_SERVER['CONTENT_TYPE'];
        }
        if (strcasecmp($key, 'Authorization') === 0 && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            return (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }
        return $default;
    }

    public function bearerToken(): ?string
    {
        $auth = $this->header('Authorization');
        if (is_string($auth) && preg_match('/^Bearer\s+(.+)$/i', trim($auth), $m)) {
            return trim($m[1]);
        }
        return null;
    }

    public function rawBody(): string
    {
        if ($this->rawBody === null) {
            $body = file_get_contents('php://input');
            $this->rawBody = $body === false ? '' : $body;
        }
        return $this->rawBody;
    }

    /** @return array<string, mixed> */
    public function json(): array
    {
        if ($this->jsonCache === null) {
            $decoded = json_decode($this->rawBody(), true);
            $this->jsonCache = is_array($decoded) ? $decoded : [];
        }
        return $this->jsonCache;
    }

    public function input(string $key, mixed $default = null): mixed
    {
        if (array_key_exists($key, $this->params)) {
            return $this->params[$key];
        }
        if (array_key_exists($key, $_POST)) {
            return $_POST[$key];
        }
        if (array_key_exists($key, $_GET)) {
            return $_GET[$key];
        }
        $json = $this->json();
        if (array_key_exists($key, $json)) {
            return $json[$key];
        }
        return $default;
    }

    public function str(string $key, string $default = ''): string
    {
        $value = $this->input($key, $default);
        if (is_array($value)) {
            return $default;
        }
        return is_scalar($value) ? (string) $value : $default;
    }

    /**
     * Read a value that may hold a list.
     *
     * The consoles expose these as "one per line" textareas, but the same field
     * is also written by API callers as a JSON array and by older clients as a
     * comma-separated string, so all three are accepted. Blank entries are
     * dropped and duplicates removed — which is what every one of those fields
     * means, and it means each caller does not have to say so.
     *
     * @return list<string>
     */
    public function list(string $key): array
    {
        $value = $this->input($key);
        if (is_string($value)) {
            $decoded = json_decode($value, true);
            $value = is_array($decoded) ? $decoded : (preg_split('/[\r\n,]+/', $value) ?: []);
        }
        if (!is_array($value)) {
            return [];
        }

        $out = [];
        foreach ($value as $item) {
            if (is_string($item) && trim($item) !== '') {
                $out[] = trim($item);
            }
        }
        return array_values(array_unique($out));
    }

    public function ip(): ?string
    {
        return Logger::clientIp();
    }
}
