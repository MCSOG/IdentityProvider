<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Minimal PHP template renderer.
 */
final class View
{
    /** @param array<string, mixed> $data */
    public static function render(string $view, array $data = [], ?string $layout = 'app'): void
    {
        $content = self::capture($view, $data);
        if ($layout === null) {
            echo $content;
            return;
        }
        echo self::capture('layouts/' . $layout, $data + ['content' => $content]);
    }

    /** @param array<string, mixed> $data */
    public static function capture(string $view, array $data = []): string
    {
        $file = IDP_ROOT . '/views/' . $view . '.php';
        if (!is_file($file)) {
            throw new \RuntimeException("View not found: {$view}");
        }
        extract($data, EXTR_SKIP);
        ob_start();
        require $file;
        return (string) ob_get_clean();
    }

    /**
     * Embed the page payload the Vue app reads from `#page-data`.
     *
     * The flags are not decoration: `JSON_HEX_TAG` stops a value containing
     * `</script>` from closing this block early, and `JSON_HEX_AMP` keeps the
     * payload valid XHTML-ish HTML. Every page uses this so the two can never
     * drift apart.
     *
     * @param array<string, mixed> $payload
     */
    public static function data(array $payload, string $id = 'page-data'): string
    {
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP;
        return '<script type="application/json" id="' . e($id) . '">'
            . json_encode($payload, $flags)
            . '</script>';
    }
}
