<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

use Mcsog\Idp\Http\Request;

/**
 * Offset pagination for the list endpoints.
 *
 * The admin console used to send the newest N rows with no way to reach older
 * ones; every list that can grow past one screen goes through here instead.
 * Page numbers are 1-based, sizes are clamped, and the response shape is always
 * `{items, total, page, per_page, pages}`.
 */
final class Paging
{
    public const MAX_PER_PAGE = 100;
    public const MAX_PAGE = 100000;

    /**
     * @return array{page:int, per_page:int, offset:int}
     */
    public static function fromRequest(Request $request, int $defaultPerPage = 25, int $maxPerPage = self::MAX_PER_PAGE): array
    {
        $page = (int) ($request->query('page', '1') ?? '1');
        $perPage = (int) ($request->query('per_page', (string) $defaultPerPage) ?? (string) $defaultPerPage);

        $page = max(1, min(self::MAX_PAGE, $page));
        $perPage = max(1, min($maxPerPage, $perPage > 0 ? $perPage : $defaultPerPage));

        return ['page' => $page, 'per_page' => $perPage, 'offset' => ($page - 1) * $perPage];
    }

    /**
     * @param list<array<string, mixed>> $items
     * @return array{items:list<array<string, mixed>>, total:int, page:int, per_page:int, pages:int}
     */
    public static function wrap(array $items, int $total, int $page, int $perPage): array
    {
        return [
            'items' => array_values($items),
            'total' => max(0, $total),
            'page' => $page,
            'per_page' => $perPage,
            'pages' => $perPage > 0 ? (int) ceil(max(0, $total) / $perPage) : 1,
        ];
    }
}
