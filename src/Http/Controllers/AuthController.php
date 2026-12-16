<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ExternalProviderRepository;
use Mcsog\Idp\Domain\LogoutNotifier;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Csrf;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\Mailer;
use Mcsog\Idp\Support\UrlPolicy;
use Mcsog\Idp\Support\View;

final class AuthController
{
    /**
     * Valid Argon2id hash used to equalize timing when the submitted identity
     * is unknown or has no password set.
     */
    private const DUMMY_PASSWORD_HASH = '$argon2id$v=19$m=65536,t=4,p=1$SEVJaUFYMnVqaDRmLzFXYw$gc6lDPngRb7RKpnTWUP1BljDRR+DXGM01gsawUEyizk';

    /**
     * Friendly text for the error codes other endpoints redirect here with.
     * Anything unknown is shown verbatim so nothing is silently swallowed.
     */
    private const ERROR_MESSAGES = [
        'account_required' => '该第三方账号尚未绑定 MCSOG ID。请先用 QQ 机器人登录，再到账号页绑定。',
        'account_disabled' => '该账号已被禁用，请联系管理员。',
        'invalid_ticket' => '登录票据无效或已过期，请重新登录。',
        'already_linked' => '该第三方账号已绑定到其他 MCSOG ID。',
        'login_required' => '请先登录后再继续。',
        'invalid_state' => '登录请求已过期，请重试。',
        'provider_unavailable' => '该登录提供商当前不可用。',
        'provider_not_found' => '未知的登录提供商。',
        'token_exchange_failed' => '登录提供商拒绝了本次请求，请重试。',
        'profile_fetch_failed' => '无法从登录提供商读取你的资料。',
        'invalid_email_token' => '这个确认链接无效或已过期（未确认的地址在 24 小时后会被自动删除）。'
            . '到账号 → 邮箱点「重发验证邮件」，或重新添加这个地址即可。',
    ];

    public function __construct(private readonly Request $request)
    {
    }

    public function showLogin(): void
    {
        if (SessionManager::check() && $this->request->str('reauth') !== '1') {
            Response::redirect($this->safeReturn('/account'));
            return;
        }
        $this->renderAuth('signin', [
            'return' => $this->request->query('return', '/account'),
            'error' => $this->errorMessage($this->request->query('error')),
            'notice' => $this->request->query('notice'),
        ]);
    }

    public function login(): void
    {
        Csrf::requireValid($this->request->str('_csrf'));

        $return = $this->safeReturn($this->request->str('return', '/account'));
        $identity = trim($this->request->str('identity'));
        $password = $this->request->str('password');
        $ip = (string) $this->request->ip();

        // Only wrong credentials are counted, so a shared/NAT address full of
        // users signing in successfully is never locked out — guessing is
        // capped at 10 per IP and 10 per normalized identifier per 5 minutes.
        $failKey = 'login_fail:' . $ip;
        $accountKey = $identity !== '' ? 'login_fail:acct:' . hash('sha256', strtolower($identity)) : null;
        if (Logger::failuresLockedOut($failKey, 10, 300)
            || ($accountKey !== null && Logger::failuresLockedOut($accountKey, 10, 300))) {
            $this->failWith('尝试次数过多，请稍等几分钟后再试。', $return);
            return;
        }

        if ($identity === '' || $password === '') {
            $this->failWith('请输入账号和密码。', $return);
            return;
        }

        $user = str_contains($identity, '@')
            ? UserRepository::findByEmail($identity)
            : (UserRepository::findByUsername($identity) ?? UserRepository::findByEmail($identity));

        $actor = $user !== null ? (string) $user['id'] : null;

        if (!UserRepository::isActive($user)) {
            password_verify($password, self::DUMMY_PASSWORD_HASH);
            Logger::recordFailure($failKey, 10, 300);
            Logger::recordFailure($accountKey, 10, 300);
            Logger::audit('login_failed', $actor, null, $ip, [
                'reason' => $user === null ? 'unknown_user' : 'disabled_user',
                'identity' => $identity,
            ]);
            $this->failWith('账号或密码不正确。', $return);
            return;
        }

        // Accounts created by the QQ bot have no password until one is set
        // from the user center — never let them in through this endpoint, and
        // avoid disclosing whether the account exists or is passwordless.
        if (!UserRepository::hasPassword($user)) {
            password_verify($password, self::DUMMY_PASSWORD_HASH);
            Logger::recordFailure($failKey, 10, 300);
            Logger::recordFailure($accountKey, 10, 300);
            Logger::audit('login_failed', $actor, null, $ip, [
                'reason' => 'no_password',
                'identity' => $identity,
            ]);
            $this->failWith('账号或密码不正确。', $return);
            return;
        }

        if (!UserRepository::verifyPassword($user, $password)) {
            Logger::recordFailure($failKey, 10, 300);
            Logger::recordFailure($accountKey, 10, 300);
            Logger::audit('login_failed', $actor, null, $ip, [
                'reason' => 'bad_password',
                'identity' => $identity,
            ]);
            $this->failWith('账号或密码不正确。', $return);
            return;
        }

        SessionManager::login((int) $user['id']);
        Response::redirect($return);
    }

    // -----------------------------------------------------------------------
    // Password recovery — two independent paths:
    //   * email  -> single-use link (needs an email address on the account)
    //   * QQ     -> sign in with the QQ bot, then set a new password
    // -----------------------------------------------------------------------

    public function showForgot(): void
    {
        if (SessionManager::check()) {
            Response::redirect('/account');
            return;
        }
        $this->renderForgot(false, $this->errorMessage($this->request->query('error')), '');
    }

    public function sendReset(): void
    {
        Csrf::requireValid($this->request->str('_csrf'));

        $email = trim($this->request->str('email'));
        $ip = (string) $this->request->ip();

        if (!Logger::rateLimit('password_reset:ip:' . $ip, 5, 3600)) {
            $this->renderForgot(true, 'Too many recovery requests. Please try again in a little while.', $email);
            return;
        }

        $user = filter_var($email, FILTER_VALIDATE_EMAIL) ? UserRepository::findByEmail($email) : null;
        if (UserRepository::isActive($user) && !empty($user['email']) && !empty($user['email_verified'])) {
            $token = Crypto::token(32);
            Database::execute(
                'DELETE FROM password_resets WHERE user_id = :u AND (used = 1 OR expires_at < :now)',
                ['u' => (int) $user['id'], 'now' => Clock::now()]
            );
            Database::insert('password_resets', [
                'user_id' => (int) $user['id'],
                'token_hash' => Crypto::hash($token),
                'ip' => $ip,
                'used' => 0,
                'created_at' => Clock::now(),
                'expires_at' => Clock::at(time() + Config::int('PASSWORD_RESET_TTL', 1800)),
            ]);

            $link = rtrim(Config::str('APP_URL', ''), '/') . '/reset?token=' . rawurlencode($token);
            $minutes = (int) round(Config::int('PASSWORD_RESET_TTL', 1800) / 60);
            $appName = Config::str('APP_NAME');
            $delivered = Mailer::send(
                (string) $user['email'],
                'Reset your ' . $appName . ' password',
                "Someone asked to reset the password for your {$appName} account.\n\n"
                . "Open this link to choose a new password (valid for {$minutes} minutes):\n"
                . $link . "\n\n"
                . "If you did not request this, you can ignore this message — your password stays unchanged.\n"
                . "Remember that you can always sign in with the QQ bot.\n"
            );
            if ($delivered) {
                Logger::audit('password_reset_requested', (string) $user['id'], null, $ip);
            } else {
                Logger::audit('password_reset_mail_failed', (string) $user['id'], null, $ip);
            }
        } else {
            Logger::audit('password_reset_requested_unknown', null, null, $ip, ['email' => $email]);
        }

        // Always the same answer, so this endpoint cannot enumerate accounts.
        $this->renderForgot(true, null, '');
    }

    public function showReset(): void
    {
        $token = (string) ($this->request->query('token', '') ?? '');
        $row = $this->findReset($token);
        $this->renderAuth('reset', [
            'token' => $row === null ? '' : $token,
            'error' => $row === null ? '该重置链接无效或已过期，请重新获取。' : null,
            'valid' => $row !== null,
        ]);
    }

    public function resetPassword(): void
    {
        Csrf::requireValid($this->request->str('_csrf'));

        $token = $this->request->str('token');
        $password = $this->request->str('password');
        $confirm = $this->request->str('password_confirm');
        $ip = (string) $this->request->ip();

        $row = $this->findReset($token);
        if ($row === null) {
            $this->renderAuth('reset', [
                'token' => '',
                'error' => '该重置链接无效或已过期，请重新获取。',
                'valid' => false,
            ]);
            return;
        }

        if (strlen($password) < 8) {
            $this->renderAuth('reset', [
                'token' => $token,
                'error' => '密码至少需要 8 个字符。',
                'valid' => true,
            ]);
            return;
        }
        if ($password !== $confirm) {
            $this->renderAuth('reset', [
                'token' => $token,
                'error' => '两次输入的密码不一致。',
                'valid' => true,
            ]);
            return;
        }

        $userId = (int) $row['user_id'];
        $user = UserRepository::find($userId);
        if (!UserRepository::isActive($user)) {
            $this->renderAuth('reset', [
                'token' => '',
                'error' => '该重置链接无效或已过期，请重新获取。',
                'valid' => false,
            ]);
            return;
        }

        // Consume the token before touching the credential.
        $consumed = Database::execute(
            'UPDATE password_resets SET used = 1 WHERE id = :id AND used = 0',
            ['id' => (int) $row['id']]
        );
        if ($consumed === 0) {
            Response::redirect('/forgot?error=invalid_token');
            return;
        }

        // Invalidate all other outstanding unused reset tokens for this user.
        Database::execute(
            'UPDATE password_resets SET used = 1 WHERE user_id = :u AND used = 0',
            ['u' => $userId]
        );

        UserRepository::updatePassword($userId, $password);

        // A reset must invalidate every session, grant and token (including
        // offline refresh tokens and sessionless tokens), otherwise a stolen
        // token would survive the very action meant to evict it.
        LogoutNotifier::globalLogout($userId, true);
        Logger::audit('password_reset_completed', (string) $userId, null, $ip);

        Response::redirect('/login?notice=' . rawurlencode('密码已更新，请重新登录。'));
    }

    /**
     * Recovery via QQ: same page, just with the QQ panel opened straight away.
     * Kept as its own URL so /forgot/qq links and bookmarks keep working.
     */
    public function forgotQq(): void
    {
        if (SessionManager::check()) {
            Response::redirect('/account?reset_password=1');
            return;
        }
        $this->renderAuth('recover', ['qqFirst' => true]);
    }

    /** @return array<string, mixed>|null */
    private function findReset(string $token): ?array
    {
        if ($token === '') {
            return null;
        }
        $row = Database::one(
            'SELECT * FROM password_resets WHERE token_hash = :h AND used = 0',
            ['h' => Crypto::hash($token)]
        );
        if ($row === null || Clock::ts((string) $row['expires_at']) < time()) {
            return null;
        }
        if (!UserRepository::isActive(UserRepository::find((int) $row['user_id']))) {
            return null;
        }
        return $row;
    }

    private function renderForgot(bool $sent, ?string $error, string $email): void
    {
        $this->renderAuth('recover', [
            'sent' => $sent,
            'error' => $error,
            'email' => $email,
        ]);
    }

    /**
     * Every authentication screen is one page: sign in, recover and reset are
     * the same task, so they share views/auth/index.php and only switch $mode.
     *
     * @param array<string, mixed> $overrides
     */
    private function renderAuth(string $mode, array $overrides = []): void
    {
        $titles = [
            'signin' => '登录',
            'recover' => '找回账号',
            'reset' => '设置新密码',
        ];

        $data = [
            'pageTitle' => $titles[$mode] ?? '登录',
            'mode' => $mode,
            'return' => $this->safeReturn($this->request->query('return', '/account')),
            'error' => null,
            'notice' => null,
            // Only the sign-in section lists the linked providers.
            'providers' => $mode === 'signin' ? ExternalProviderRepository::all(true) : [],
            'sent' => false,
            'email' => '',
            'mailConfigured' => Mailer::isConfigured(),
            'qqFirst' => false,
            'token' => '',
            'valid' => true,
            // After a QQ recovery the user lands in the account page on the
            // password tab, which is where a new password is set.
            'resetReturn' => '/account?reset_password=1',
            // The sign-in / recovery page is a centred Element Plus page.
            'centered' => true,
            'pageScript' => 'auth.js',
        ];

        $page = array_merge($data, $overrides);
        // The page (and the login code it asks for) may only carry a same-site
        // path: `return` comes in as a query parameter, and an absolute one here
        // would become an off-site jump after signing in.
        $page['return'] = $this->safeReturn((string) ($page['return'] ?? '/account'));
        // Which application this sign-in is for — resolved from the return path
        // so the page can say it and the robot's message can name it.
        $page = array_merge($page, $this->authorizationTarget($page['return']));
        $page['seo'] = $this->buildSeo($mode, (bool) ($page['qqFirst'] ?? false), (string) ($page['clientId'] ?? ''));

        View::render('auth/index', $page, 'app');
    }

    /**
     * Build SEO & GEO metadata for public authentication entry pages.
     *
     * Transactional flows (password reset tokens, OAuth authorization redirects)
     * are kept noindex so query parameters and client contexts are not indexed.
     *
     * @return array<string, mixed>
     */
    private function buildSeo(string $mode, bool $qqFirst, string $clientId): array
    {
        $appName = Config::str('APP_NAME');
        $baseUrl = rtrim(Config::str('APP_URL'), '/');

        if ($mode === 'reset') {
            return [
                'title' => '设置新密码',
                'description' => $appName . ' 密码重置页面。',
                'robots' => 'noindex, nofollow, noarchive',
            ];
        }

        if ($mode === 'recover') {
            $path = $qqFirst ? '/forgot/qq' : '/forgot';
            return [
                'title' => $qqFirst ? 'QQ 找回账号' : '找回账号',
                'description' => $qqFirst
                    ? '通过 QQ 机器人安全验证本人身份，快速找回并重设您的 ' . $appName . ' 账号密码。'
                    : '通过已验证主邮箱或 QQ 机器人找回您的 ' . $appName . ' 账号与密码。',
                'canonical' => $baseUrl . $path,
                'robots' => 'index, follow',
                'jsonLd' => [
                    '@context' => 'https://schema.org',
                    '@type' => 'WebPage',
                    'name' => ($qqFirst ? 'QQ 找回账号' : '找回账号') . ' · ' . $appName,
                    'url' => $baseUrl . $path,
                    'inLanguage' => 'zh-CN',
                    'isPartOf' => [
                        '@type' => 'WebSite',
                        'name' => $appName,
                        'url' => $baseUrl . '/',
                    ],
                ],
            ];
        }

        $isOAuthReturn = $clientId !== '' || $this->request->str('reauth') === '1';
        $desc = $appName . ' 统一身份认证与单点登录（SSO）入口，支持 QQ 机器人、账号密码及第三方 OAuth（GitHub、Google、Microsoft 等）安全登录，全面兼容 OpenID Connect 1.0 与 OAuth 2.1 标准。';

        return [
            'title' => '登录',
            'description' => $desc,
            'canonical' => $baseUrl . '/login',
            'robots' => $isOAuthReturn ? 'noindex, nofollow, noarchive' : 'index, follow',
            'noscriptSummary' => $desc,
            'jsonLd' => [
                '@context' => 'https://schema.org',
                '@graph' => [
                    [
                        '@type' => 'WebSite',
                        '@id' => $baseUrl . '/#website',
                        'name' => $appName,
                        'url' => $baseUrl . '/',
                        'inLanguage' => 'zh-CN',
                        'description' => $desc,
                    ],
                    [
                        '@type' => 'WebApplication',
                        '@id' => $baseUrl . '/#webapp',
                        'name' => $appName,
                        'url' => $baseUrl . '/login',
                        'applicationCategory' => 'SecurityApplication',
                        'operatingSystem' => 'All',
                        'inLanguage' => 'zh-CN',
                        'description' => $desc,
                        'featureList' => [
                            'OpenID Connect 1.0',
                            'OAuth 2.0 & OAuth 2.1 (PKCE S256)',
                            'Single Sign-On (SSO)',
                            'Device Authorization Grant (RFC 8628)',
                            'Multi-provider External OAuth Login',
                        ],
                    ],
                ],
            ],
        ];
    }

    /**
     * What `return` says this sign-in is for.
     *
     * When an authorization request sent the browser here, `return` is that
     * request's URL, which names the client and the scopes it wants. Resolving
     * them lets the sign-in page — and, through the login code's meta, the
     * robot's message — name the application instead of leaving the user to
     * guess whether they are signing in to the account page or to some site.
     * The client is looked up here, so nothing the browser sends decides what is
     * displayed; the page only echoes these values back.
     *
     * @return array{clientId: string, appName: string, siteUrl: string, scopes: string}
     */
    private function authorizationTarget(string $return): array
    {
        $none = ['clientId' => '', 'appName' => '', 'siteUrl' => '', 'scopes' => ''];

        $parts = parse_url($return);
        if (!is_array($parts) || ($parts['path'] ?? '') !== '/oauth/authorize') {
            return $none;
        }
        parse_str((string) ($parts['query'] ?? ''), $query);
        $clientId = is_string($query['client_id'] ?? null) ? $query['client_id'] : '';
        $client = $clientId === '' ? null : ClientRepository::find($clientId);
        if ($client === null) {
            return $none;
        }

        $requested = is_string($query['scope'] ?? null) ? $query['scope'] : '';
        $scopes = Scope::normalize(Scope::parse($requested), ClientRepository::allowedScopes($client));
        $redirectUri = is_string($query['redirect_uri'] ?? null) ? $query['redirect_uri'] : null;

        return [
            'clientId' => (string) $client['client_id'],
            'appName' => (string) $client['name'],
            'siteUrl' => ClientRepository::homepage($client, $redirectUri),
            'scopes' => Scope::join($scopes),
        ];
    }

    /**
     * Sign out of this browser session.
     *
     * `POST /logout` requires a valid CSRF token. `GET /logout` never logs out
     * a signed-in user without a valid `_csrf` token so cross-site GET requests
     * (e.g. `<img src="/logout">`) cannot force-logout victims.
     */
    public function logout(): void
    {
        if ($this->request->method() === 'POST') {
            Csrf::requireValid($this->request->str('_csrf'));
        } else {
            if (!Csrf::verify($this->request->str('_csrf'))) {
                if (SessionManager::check()) {
                    Response::redirect('/account');
                    return;
                }
                $target = $this->request->str('post_logout_redirect_uri');
                if ($target !== '' && $this->isAllowedLogoutTarget($target)) {
                    Response::redirect($target);
                    return;
                }
                Response::redirect('/login');
                return;
            }
        }

        $userId = SessionManager::id();
        SessionManager::logout();
        Logger::audit('user_logout', $userId === null ? null : (string) $userId, null, $this->request->ip());

        $target = $this->request->str('post_logout_redirect_uri');
        if ($target !== '' && $this->isAllowedLogoutTarget($target)) {
            Response::redirect($target);
            return;
        }
        Response::redirect('/login');
    }

    private function failWith(string $message, string $return): void
    {
        $this->renderAuth('signin', [
            'return' => $return,
            'error' => $message,
        ]);
        http_response_code(401);
    }

    private function errorMessage(?string $code): ?string
    {
        if ($code === null || $code === '') {
            return null;
        }
        return self::ERROR_MESSAGES[$code] ?? $code;
    }

    /** Only allow same-site relative paths, to prevent open redirects. */
    private function safeReturn(string $value): string
    {
        return UrlPolicy::safeLocalPath($value);
    }

    /**
     * Is this a URL one of our clients registered for post-logout redirection?
     *
     * The match is exact (scheme, host, port, path, query) against a client's
     * `logout_callback_url` or one of its `redirect_uri` values. Anything looser
     * — a prefix test in particular — turns `/logout` into an open redirect.
     */
    private function isAllowedLogoutTarget(string $target): bool
    {
        foreach (ClientRepository::all() as $client) {
            $callback = (string) ($client['logout_callback_url'] ?? '');
            if ($callback !== '' && UrlPolicy::sameUrl($target, $callback)) {
                return true;
            }
            foreach (ClientRepository::redirectUris($client) as $uri) {
                if (UrlPolicy::sameUrl($target, (string) $uri)) {
                    return true;
                }
            }
        }
        return false;
    }
}
