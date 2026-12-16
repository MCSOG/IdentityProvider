<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ExternalProviderRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\OAuth\ExternalLoginService;

/**
 * Third-party OAuth2 sign-in (GitHub / Google / Microsoft / custom).
 *
 * Thin HTTP layer over ExternalLoginService.
 */
final class ExternalAuthController
{
    public function __construct(private readonly Request $request)
    {
    }

    /** Public list used by external integrations to render login buttons. */
    public function providers(): void
    {
        $items = [];
        foreach (ExternalProviderRepository::all(true) as $provider) {
            $items[] = [
                'key' => (string) $provider['provider_key'],
                'name' => (string) $provider['display_name'],
                'preset' => (string) $provider['preset'],
                // The provider's own login-button artwork, when it has one.
                'logo' => (string) ($provider['logo_url'] ?? ''),
            ];
        }
        Response::json(['items' => $items]);
    }

    /** GET /auth/{provider} — start the upstream authorization. */
    public function start(): void
    {
        $key = (string) $this->request->param('provider', '');
        $purpose = $this->request->query('purpose', 'login') === 'bind' ? 'bind' : 'login';
        $return = (string) ($this->request->query('return', '/account') ?? '/account');

        $result = ExternalLoginService::start($key, $purpose, $return);
        if (($result['ok'] ?? false) !== true) {
            $error = (string) ($result['error'] ?? 'provider_unavailable');
            if ($error === 'login_required') {
                Response::redirect('/login?return=' . rawurlencode('/account'));
                return;
            }
            Response::redirect('/login?error=' . rawurlencode($error));
            return;
        }

        Response::redirect((string) $result['authorize_url']);
    }

    /** GET /auth/{provider}/callback */
    public function callback(): void
    {
        $result = ExternalLoginService::complete(
            (string) ($this->request->query('state', '') ?? ''),
            $this->request->query('code'),
            $this->request->query('error')
        );

        if (($result['ok'] ?? false) === true) {
            Response::redirect((string) $result['next']);
            return;
        }

        $error = (string) ($result['error'] ?? 'login_failed');
        $next = (string) ($result['next'] ?? '/account');

        // A failed link attempt happens while the user is still signed in, so
        // send them back to the account page rather than the login screen.
        if (($result['purpose'] ?? 'login') === 'bind' && SessionManager::id() !== null) {
            $separator = str_contains($next, '?') ? '&' : '?';
            Response::redirect($next . $separator . http_build_query(['bind' => 'error', 'error' => $error]));
            return;
        }

        Response::redirect('/login?' . http_build_query(['error' => $error, 'return' => $next]));
    }
}
