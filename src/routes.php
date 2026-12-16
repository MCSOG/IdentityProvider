<?php
/**
 * Route table.
 *
 * One group only: this application's own routes. The old services exposed every
 * JSON endpoint as `/api/<file>` too, but the relying parties and the SDKs use
 * `/oauth/*`, so those aliases are not carried over — nothing here exists for
 * the retired old front ends.
 */

declare(strict_types=1);

use Mcsog\Idp\Http\Controllers\AccountController;
use Mcsog\Idp\Http\Controllers\AdminController;
use Mcsog\Idp\Http\Controllers\AuthController;
use Mcsog\Idp\Http\Controllers\DeveloperController;
use Mcsog\Idp\Http\Controllers\ExternalAuthController;
use Mcsog\Idp\Http\Controllers\HeadlessController;
use Mcsog\Idp\Http\Controllers\LoginCodeController;
use Mcsog\Idp\Http\Controllers\MailAuthController;
use Mcsog\Idp\Http\Controllers\SeoController;
use Mcsog\Idp\Http\Controllers\WellKnownController;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Http\Router;
use Mcsog\Idp\OAuth\AuthorizationServer;
use Mcsog\Idp\OAuth\DeviceFlow;
use Mcsog\Idp\OAuth\TokenService;

/** @var Router $router */

// ---------------------------------------------------------------------------
// Home & SEO / GEO discovery
// ---------------------------------------------------------------------------
$router->get('/', static function (Request $request): void {
    \Mcsog\Idp\Domain\SessionManager::user() !== null
        ? Response::redirect('/account')
        : Response::redirect('/login');
});
$router->get('/robots.txt', static fn () => (new SeoController())->robots());
$router->get('/sitemap.xml', static fn () => (new SeoController())->sitemap());
$router->get('/llms.txt', static fn () => (new SeoController())->llms());

// ---------------------------------------------------------------------------
// Authentication (unified frontend — one login page for every entry point)
// ---------------------------------------------------------------------------
$router->get('/login', static fn (Request $r) => (new AuthController($r))->showLogin());
$router->post('/login', static fn (Request $r) => (new AuthController($r))->login());
// Password recovery: single-use email link, or QQ sign-in then set a password.
$router->get('/forgot', static fn (Request $r) => (new AuthController($r))->showForgot());
$router->post('/forgot', static fn (Request $r) => (new AuthController($r))->sendReset());
$router->get('/forgot/qq', static fn (Request $r) => (new AuthController($r))->forgotQq());
$router->get('/reset', static fn (Request $r) => (new AuthController($r))->showReset());
$router->post('/reset', static fn (Request $r) => (new AuthController($r))->resetPassword());
$router->post('/logout', static fn (Request $r) => (new AuthController($r))->logout());
$router->get('/logout', static fn (Request $r) => (new AuthController($r))->logout());

// Contact email addresses (GitHub-style: several per account, one primary).
$router->get('/account/emails/verify', static fn (Request $r) => (new AccountController($r))->verifyEmail());
$router->post('/account/emails/verify', static fn (Request $r) => (new AccountController($r))->verifyEmail());
$router->get('/account/api/emails', static fn (Request $r) => (new AccountController($r))->emails());
$router->post('/account/api/emails/add', static fn (Request $r) => (new AccountController($r))->addEmail());
$router->post('/account/api/emails/resend', static fn (Request $r) => (new AccountController($r))->resendEmail());
$router->post('/account/api/emails/send-verification', static fn (Request $r) => (new AccountController($r))->sendVerificationEmail());
$router->post('/account/api/emails/primary', static fn (Request $r) => (new AccountController($r))->primaryEmail());
$router->post('/account/api/emails/remove', static fn (Request $r) => (new AccountController($r))->removeEmail());

// ---------------------------------------------------------------------------
// Third-party OAuth login (GitHub / Google / Microsoft / custom)
// Order matters: /auth/providers must precede /auth/{provider}.
// ---------------------------------------------------------------------------
$router->get('/auth/providers', static fn (Request $r) => (new ExternalAuthController($r))->providers());
$router->get('/auth/{provider}', static fn (Request $r) => (new ExternalAuthController($r))->start());
$router->get('/auth/{provider}/callback', static fn (Request $r) => (new ExternalAuthController($r))->callback());

// ---------------------------------------------------------------------------
// OAuth 2.0 / 2.1 / OIDC endpoints (one namespace).
//
// OAuth 2.0 and OAuth 2.1 share these endpoints: which rules apply is a
// per-client setting (`clients.protocol_version`, Admin → Applications), not a
// path prefix. OIDC is the same endpoints plus the `openid` scope.
// ---------------------------------------------------------------------------
$router->get('/oauth/authorize', static fn (Request $r) => (new AuthorizationServer($r))->authorize());
$router->post('/oauth/authorize', static fn (Request $r) => (new AuthorizationServer($r))->authorize());
$router->post('/oauth/authorize/decision', static fn (Request $r) => (new AuthorizationServer($r))->decision());
$router->post('/oauth/token', static fn (Request $r) => (new TokenService($r))->token());
$router->post('/oauth/revoke', static fn (Request $r) => (new TokenService($r))->revoke());
$router->post('/oauth/introspect', static fn (Request $r) => (new TokenService($r))->introspect());
$router->get('/oauth/userinfo', static fn (Request $r) => (new TokenService($r))->userinfo());
$router->post('/oauth/userinfo', static fn (Request $r) => (new TokenService($r))->userinfo());
$router->post('/oauth/device_authorize', static fn (Request $r) => (new DeviceFlow($r))->authorize());
$router->get('/device', static fn (Request $r) => (new DeviceFlow($r))->activate());
$router->post('/device', static fn (Request $r) => (new DeviceFlow($r))->activate());

// Mail authentication for a **remote** Dovecot (no database access needed).
$router->post('/oauth/mail/verify', static fn (Request $r) => (new MailAuthController($r))->verify());
$router->any('/oauth/mail/user', static fn (Request $r) => (new MailAuthController($r))->user());
$router->any('/oauth/mail/export', static fn (Request $r) => (new MailAuthController($r))->export());

// ---------------------------------------------------------------------------
// /oidc/* — OpenID Connect specific endpoints.
//
// The canonical discovery document stays at /.well-known/openid-configuration;
// these are the namespaced equivalents for clients that hardcode explicit paths.
// ---------------------------------------------------------------------------
$router->get('/oidc/userinfo', static fn (Request $r) => (new TokenService($r))->userinfo());
$router->post('/oidc/userinfo', static fn (Request $r) => (new TokenService($r))->userinfo());
$router->get('/oidc/jwks.json', static fn (Request $r) => (new WellKnownController())->jwks());
$router->get('/oidc/.well-known/openid-configuration', static fn (Request $r) => (new WellKnownController())->configuration());
$router->get('/oidc/logout', static fn (Request $r) => (new AuthController($r))->logout());
$router->post('/oidc/logout', static fn (Request $r) => (new AuthController($r))->logout());

// ---------------------------------------------------------------------------
// Discovery.
//
//   /.well-known/openid-configuration      OIDC Discovery 1.0
//   /.well-known/oauth-authorization-server RFC 8414 (OAuth-only clients)
//   /.well-known/jwks.json                  signing keys (free path)
// ---------------------------------------------------------------------------
$router->get('/.well-known/openid-configuration', static fn (Request $r) => (new WellKnownController())->configuration());
$router->get('/.well-known/oauth-authorization-server', static fn (Request $r) => (new WellKnownController())->oauthAuthorizationServer());
$router->get('/.well-known/jwks.json', static fn (Request $r) => (new WellKnownController())->jwks());

// ---------------------------------------------------------------------------
// User center
// ---------------------------------------------------------------------------
$router->get('/account', static fn (Request $r) => (new AccountController($r))->index());
// Lazily collect profile data a flow needs (e.g. before an authorization grant).
$router->get('/account/complete', static fn (Request $r) => (new AccountController($r))->complete());
$router->get('/account/api/profile', static fn (Request $r) => (new AccountController($r))->profile());
$router->post('/account/api/profile', static fn (Request $r) => (new AccountController($r))->updateProfile());
$router->post('/account/api/username', static fn (Request $r) => (new AccountController($r))->changeUsername());
$router->post('/account/api/password', static fn (Request $r) => (new AccountController($r))->changePassword());
$router->get('/account/api/sessions', static fn (Request $r) => (new AccountController($r))->sessions());
$router->post('/account/api/sessions/revoke', static fn (Request $r) => (new AccountController($r))->revokeSession());
$router->post('/account/api/logout-all', static fn (Request $r) => (new AccountController($r))->logoutAll());
$router->post('/account/api/global-logout', static fn (Request $r) => (new AccountController($r))->globalLogout());
$router->get('/account/api/authorizations', static fn (Request $r) => (new AccountController($r))->authorizations());
$router->post('/account/api/authorizations/revoke', static fn (Request $r) => (new AccountController($r))->revokeAuthorization());
$router->get('/account/api/security-logs', static fn (Request $r) => (new AccountController($r))->securityLogs());
$router->get('/account/api/external-accounts', static fn (Request $r) => (new AccountController($r))->externalAccounts());
$router->post('/account/api/external/bind', static fn (Request $r) => (new AccountController($r))->bindExternal());
$router->post('/account/api/external/unbind', static fn (Request $r) => (new AccountController($r))->unbindExternal());

// Mail: mailboxes are created and assigned by administrators; the user only
// mints and revokes app passwords for them. Nothing here creates, claims or
// releases a mailbox.
$router->get('/account/api/mailboxes', static fn (Request $r) => (new AccountController($r))->mailboxes());
$router->get('/account/api/app-passwords', static fn (Request $r) => (new AccountController($r))->appPasswords());
$router->post('/account/api/app-passwords/create', static fn (Request $r) => (new AccountController($r))->createAppPassword());
$router->post('/account/api/app-passwords/revoke', static fn (Request $r) => (new AccountController($r))->revokeAppPassword());

// Application console: every normal user account may own applications
// (administrators cannot).
$router->get('/account/api/apps', static fn (Request $r) => (new DeveloperController($r))->apps());
$router->post('/account/api/apps/create', static fn (Request $r) => (new DeveloperController($r))->create());
$router->post('/account/api/apps/update', static fn (Request $r) => (new DeveloperController($r))->update());
$router->post('/account/api/apps/reset-secret', static fn (Request $r) => (new DeveloperController($r))->resetSecret());
$router->post('/account/api/apps/delete', static fn (Request $r) => (new DeveloperController($r))->delete());

// ---------------------------------------------------------------------------
// Admin backend
// ---------------------------------------------------------------------------
$router->get('/admin', static fn (Request $r) => (new AdminController($r))->dashboard());
$router->get('/admin/api/stats', static fn (Request $r) => (new AdminController($r))->stats());
$router->get('/admin/api/clients', static fn (Request $r) => (new AdminController($r))->clients());
$router->post('/admin/api/clients/create', static fn (Request $r) => (new AdminController($r))->createClient());
$router->post('/admin/api/clients/update', static fn (Request $r) => (new AdminController($r))->updateClient());
$router->post('/admin/api/clients/delete', static fn (Request $r) => (new AdminController($r))->deleteClient());
$router->get('/admin/api/users', static fn (Request $r) => (new AdminController($r))->users());
$router->post('/admin/api/users/update', static fn (Request $r) => (new AdminController($r))->updateUser());
$router->get('/admin/api/audit', static fn (Request $r) => (new AdminController($r))->audit());
$router->get('/admin/api/providers', static fn (Request $r) => (new AdminController($r))->providers());
$router->post('/admin/api/providers/create', static fn (Request $r) => (new AdminController($r))->createProvider());
$router->post('/admin/api/providers/update', static fn (Request $r) => (new AdminController($r))->updateProvider());
$router->post('/admin/api/providers/delete', static fn (Request $r) => (new AdminController($r))->deleteProvider());
$router->get('/admin/api/apps/pending', static fn (Request $r) => (new AdminController($r))->pendingApps());
$router->post('/admin/api/apps/review', static fn (Request $r) => (new AdminController($r))->reviewApp());
// Mail inventory (domains + mailboxes) is administrator-owned.
$router->get('/admin/api/mailboxes', static fn (Request $r) => (new AdminController($r))->mailboxes());
$router->post('/admin/api/mailboxes/create', static fn (Request $r) => (new AdminController($r))->createMailbox());
$router->post('/admin/api/mailboxes/assign', static fn (Request $r) => (new AdminController($r))->assignMailbox());
$router->post('/admin/api/mailboxes/delete', static fn (Request $r) => (new AdminController($r))->deleteMailbox());
$router->post('/admin/api/mail-domains/app-passwords', static fn (Request $r) => (new AdminController($r))->setDomainAppPasswords());

// ---------------------------------------------------------------------------
// Login code — the sign-in page displays it, the user sends it to the robot,
// and the browser polls until the robot has confirmed it. An integration that
// renders its own sign-in page gets a code through /headless/authorize.
//
// The old service also served these under `/api/<file>`, but only its own
// front ends (long gone) called those names: every relying party and every SDK
// uses `/oauth/*`, which is what is kept.
// ---------------------------------------------------------------------------
$router->post('/oauth/create_login_code', static fn (Request $r) => (new LoginCodeController($r))->createLoginCode());
$router->get('/oauth/login_status', static fn (Request $r) => (new LoginCodeController($r))->loginStatus());
$router->post('/oauth/login_status', static fn (Request $r) => (new LoginCodeController($r))->loginStatus());
// Polling needs the `poll_secret` the creator got back, which is what
// authorises it — the method itself is not the security boundary here.
$router->post('/oauth/poll_login', static fn (Request $r) => (new AuthorizationServer($r))->pollLogin());

// An integration signs the request with its own client_secret (`X-Headless-*`)
// and shows the code on its own page.
$router->post('/headless/authorize', static fn (Request $r) => (new HeadlessController($r))->authorize());
