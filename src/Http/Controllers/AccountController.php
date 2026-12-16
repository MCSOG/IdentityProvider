<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\EmailRepository;
use Mcsog\Idp\Domain\ExternalProviderRepository;
use Mcsog\Idp\Domain\LogoutNotifier;
use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Domain\ProfileCompleteness;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Csrf;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\Paging;
use Mcsog\Idp\Support\Roles;
use Mcsog\Idp\Support\UrlPolicy;
use Mcsog\Idp\Support\View;

final class AccountController
{
    public function __construct(private readonly Request $request)
    {
    }

    private function requireUser(): array
    {
        $user = SessionManager::user();
        if ($user === null) {
            if ($this->request->isAjax()) {
                Response::json(['error' => 'login_required'], 401);
            } else {
                $return = (string) ($_SERVER['REQUEST_URI'] ?? '/account');
                Response::redirect('/login?return=' . rawurlencode($return));
            }
            exit;
        }
        // Administrators are users of this IdP too: the same account carries a
        // `sub`, can be granted access to applications, and has to be able to
        // complete its own profile — the authorization endpoint sends *everyone*
        // here when a requested scope needs data the account does not have yet.
        // Only *owning* applications is reserved for non-admin accounts (the
        // page hides that tab via `canDevelop`, and DeveloperController refuses).
        return $user;
    }

    /** Only allow same-site relative paths, to prevent open redirects. */
    private function safePath(string $value): string
    {
        return UrlPolicy::safeLocalPath($value);
    }

    public function index(): void
    {
        $user = $this->requireUser();
        $missingProfile = ProfileCompleteness::missingIn($user, ProfileCompleteness::configured());
        View::render('account/index', [
            'pageTitle' => '账号',
            'user' => $user,
            'profile' => UserRepository::profile((int) $user['id']),
            'sessionId' => (int) ($_SESSION['session_id'] ?? 0),
            'canDevelop' => Roles::canDevelop($user['role'] ?? null),
            'missingProfile' => $missingProfile,
            'profileLabels' => ProfileCompleteness::labels($missingProfile),
            'requiredFields' => ProfileCompleteness::configured(),
            'usernameMin' => UserRepository::USERNAME_MIN,
            'usernameMax' => UserRepository::USERNAME_MAX,
            // Lazy-completion task, when the authorization endpoint sent the
            // user here because a requested scope needs data we do not have.
            'task' => $this->completionTask($user),
            // Set by the QQ recovery flow: open the page on the password tab.
            'focusPassword' => $this->request->query('reset_password') !== null,
            // Short-lived flag granted after QQ recovery verification.
            'canResetWithoutCurrent' => $this->canResetWithoutCurrent((int) $user['id']),
            // Vue + Element Plus page bundle (see views/layouts/app.php).
            'pageScript' => 'account.js',
        ], 'app');
    }

    private function canResetWithoutCurrent(int $userId): bool
    {
        return (int) ($_SESSION['qq_recovery_uid'] ?? 0) === $userId
            && (int) ($_SESSION['qq_recovery_until'] ?? 0) >= time();
    }

    /**
     * Describe the pending lazy-completion task, if any.
     *
     * The user center is the single place where account data is edited, so when
     * the authorization endpoint needs a nickname or an email address it sends
     * the user here (via /account/complete) with the fields it needs and where
     * to go afterwards.
     *
     * @param array<string,mixed> $user
     * @return array<string,mixed>
     */
    private function completionTask(array $user): array
    {
        $idle = [
            'active' => false,
            'fields' => [],
            'labels' => [],
            'return' => '',
            'clientName' => '',
        ];

        if ($this->request->query('complete') === null) {
            return $idle;
        }

        $fields = ProfileCompleteness::filterFields((string) ($this->request->query('fields', '') ?? ''));
        if ($fields === []) {
            $fields = ProfileCompleteness::configured();
        }
        $missing = ProfileCompleteness::missingIn($user, $fields);
        if ($missing === []) {
            return $idle;
        }

        return [
            'active' => true,
            'fields' => array_values($missing),
            'labels' => ProfileCompleteness::labels($missing),
            'return' => $this->safePath((string) ($this->request->query('return', '/account') ?? '/account')),
            'clientName' => trim((string) ($this->request->query('client', '') ?? '')),
        ];
    }

    /**
     * Legacy entry point for lazy profile completion.
     *
     * It is no longer a page of its own: everything it collected is edited on
     * /account, so the task is handed over there and this URL only forwards.
     */
    public function complete(): void
    {
        $user = $this->requireUser();

        $query = ['complete' => '1'];
        foreach (['fields', 'return', 'client'] as $key) {
            $value = $this->request->query($key, '');
            if (is_string($value) && $value !== '') {
                $query[$key] = $value;
            }
        }

        // Nothing to do? Go straight back where the caller wanted to end up.
        $fields = ProfileCompleteness::filterFields((string) ($this->request->query('fields', '') ?? ''));
        if ($fields === []) {
            $fields = ProfileCompleteness::configured();
        }
        if (ProfileCompleteness::missingIn($user, $fields) === []) {
            Response::redirect($this->safePath((string) ($this->request->query('return', '/account') ?? '/account')));
            return;
        }

        Response::redirect('/account?' . http_build_query($query));
    }

    public function sessions(): void
    {
        $user = $this->requireUser();
        Response::json([
            'items' => SessionManager::activeSessions((int) $user['id'], (int) ($_SESSION['session_id'] ?? 0)),
        ]);
    }

    public function revokeSession(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $id = (int) $this->request->str('id');
        $row = Database::one('SELECT id FROM sessions WHERE id = :id AND user_id = :uid', [
            ':id' => $id,
            ':uid' => (int) $user['id'],
        ]);
        if ($row === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }
        // Just drop the session row. Revoking the tokens it issued would sign
        // the user out of applications, which only the global logout does.
        Database::delete('sessions', ['id' => $id]);
        Logger::audit('session_revoked', (string) $user['id'], null, $this->request->ip(), ['session_id' => $id]);
        Response::json(['ok' => true]);
    }

    public function logoutAll(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $current = (int) ($_SESSION['session_id'] ?? 0);

        $affected = Database::execute(
            'DELETE FROM sessions WHERE user_id = :u AND id <> :cur',
            ['u' => (int) $user['id'], 'cur' => $current]
        );
        Logger::audit('logout_all', (string) $user['id'], null, $this->request->ip(), ['sessions' => $affected]);
        Response::json(['ok' => true, 'revoked_sessions' => $affected]);
    }

    /**
     * Revoke every grant/token for the user, notify relying parties and sign out.
     * This is the legacy "global logout" behaviour.
     */
    public function globalLogout(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $result = LogoutNotifier::globalLogout((int) $user['id']);
        SessionManager::logout();
        Response::json(['ok' => true, 'logout_result' => $result]);
    }

    public function profile(): void
    {
        $user = $this->requireUser();
        $profile = UserRepository::profile((int) $user['id']);
        Response::json([
            'user' => [
                'id' => (int) $user['id'],
                'username' => $user['username'],
                'email' => $user['email'],
                'role' => $user['role'],
                'qq_id' => $user['qq_id'] === null ? null : (int) $user['qq_id'],
                'has_password' => !empty($user['password_hash']),
                'created_at' => $user['created_at'],
            ],
            'profile' => $profile,
        ]);
    }

    public function updateProfile(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $input = [
            'nickname' => $this->request->str('nickname'),
            'bio' => $this->request->str('bio'),
            'avatar_url' => $this->request->str('avatar_url'),
            'email' => $this->request->str('email'),
        ];

        // The account page insists on the profile fields this deployment made
        // mandatory; validation and persistence live in UserRepository so the
        // profile-completion form cannot disagree with this endpoint.
        if (trim($input['nickname']) === '' && in_array('nickname', ProfileCompleteness::configured(), true)) {
            Response::json(['error' => 'nickname_required'], 422);
            return;
        }

        $email = trim($input['email']);
        if ($email !== '' && strcasecmp($email, (string) $user['email']) !== 0) {
            if (!Logger::rateLimit('email_add:' . (int) $user['id'], 10, 3600)) {
                Response::json(['error' => 'rate_limit_exceeded'], 429);
                return;
            }
        }

        $result = UserRepository::applyProfileEdit($user, $input);
        if (($result['ok'] ?? false) !== true) {
            Response::json(['error' => (string) ($result['error'] ?? 'error')], (int) ($result['status'] ?? 422));
            return;
        }

        if (isset($result['email'])) {
            Logger::audit('email_added', (string) $user['id'], null, $this->request->ip(), [
                'email' => $result['email'],
                'mail_sent' => (bool) ($result['email_verification_sent'] ?? false),
            ]);
        }
        Logger::audit('profile_updated', (string) $user['id'], null, $this->request->ip());
        Response::json([
            'ok' => true,
            'email_verification_sent' => (bool) ($result['email_verification_sent'] ?? false),
            // Whether the account can now hand out an address at all — the
            // completion flow only lets the user continue when this is true.
            'email_verified' => EmailRepository::hasVerifiedPrimary((int) $user['id']),
        ]);
    }

    /**
     * Change the account's own username.
     *
     * The username is an internal/admin-facing label and the password-login
     * identifier — it is not exposed in any token or userinfo claim.
     */
    public function changeUsername(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        if (!Logger::rateLimit('username_change:' . $userId, 3, 86400)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $username = trim($this->request->str('username'));
        $result = UserRepository::updateUsername($userId, $username);
        if ($result !== 'ok') {
            Response::json(['error' => $result], 422);
            return;
        }

        Logger::audit('username_changed', (string) $userId, null, $this->request->ip(), [
            'from' => (string) $user['username'],
            'to' => $username,
        ]);
        Response::json(['ok' => true, 'username' => $username]);
    }

    public function changePassword(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $userId = (int) $user['id'];
        $current = $this->request->str('current_password');
        $new = $this->request->str('new_password');
        $confirm = $this->request->str('new_password_confirm');

        $canBypassCurrent = $this->canResetWithoutCurrent($userId);

        if (!empty($user['password_hash']) && !$canBypassCurrent) {
            $pwFailKey = 'pw_change:' . $userId;
            if (Logger::failuresLockedOut($pwFailKey, 10, 900)) {
                Response::json(['error' => 'rate_limit_exceeded'], 429);
                return;
            }
            if (!UserRepository::verifyPassword($user, $current)) {
                Logger::recordFailure($pwFailKey, 10, 900);
                Response::json(['error' => 'invalid_current_password'], 403);
                return;
            }
        }
        if (strlen($new) < 8) {
            Response::json(['error' => 'password_too_short'], 422);
            return;
        }
        if ($new !== $confirm) {
            Response::json(['error' => 'password_mismatch'], 422);
            return;
        }

        if ($canBypassCurrent) {
            unset($_SESSION['qq_recovery_uid'], $_SESSION['qq_recovery_until']);
        }

        UserRepository::updatePassword($userId, $new);
        Database::execute(
            'UPDATE password_resets SET used = 1 WHERE user_id = :u AND used = 0',
            ['u' => $userId]
        );
        SessionManager::revokeAllForUser($userId, SessionManager::currentSessionId());
        Logger::audit('password_changed', (string) $userId, null, $this->request->ip());
        Response::json(['ok' => true]);
    }

    public function authorizations(): void
    {
        $user = $this->requireUser();
        $rows = ConsentRepository::listForUser((int) $user['id']);
        $items = [];
        foreach ($rows as $row) {
            $items[] = [
                'id' => (int) $row['id'],
                'client_id' => $row['client_id'],
                'client_name' => $row['client_name'] ?? $row['client_id'],
                'scopes' => Scope::decode($row['scope'] ?? null),
                'created_at' => $row['created_at'],
            ];
        }
        Response::json(['items' => $items]);
    }

    public function revokeAuthorization(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $clientId = $this->request->str('client_id');
        if ($clientId === '') {
            Response::json(['error' => 'missing_client_id'], 422);
            return;
        }
        ConsentRepository::revokeGrant((int) $user['id'], $clientId);
        Logger::audit('authorization_revoked', (string) $user['id'], $clientId, $this->request->ip());
        Response::json(['ok' => true]);
    }

    public function securityLogs(): void
    {
        $user = $this->requireUser();
        $actor = (string) $user['id'];
        $p = Paging::fromRequest($this->request, 25);
        $total = (int) (Database::one('SELECT COUNT(*) AS c FROM audit_logs WHERE actor = :actor', [':actor' => $actor])['c'] ?? 0);
        $rows = Database::all(
            'SELECT event_type, ip, details, created_at FROM audit_logs
             WHERE actor = :actor ORDER BY id DESC'
            . ' LIMIT ' . $p['per_page'] . ' OFFSET ' . $p['offset'],
            [':actor' => $actor]
        );
        Response::json(Paging::wrap($rows, $total, $p['page'], $p['per_page']));
    }

    public function externalAccounts(): void
    {
        $user = $this->requireUser();
        $userId = (int) $user['id'];

        $bound = [];
        foreach (UserRepository::externalAccounts($userId) as $row) {
            $provider = ExternalProviderRepository::find((string) $row['provider']);
            $bound[] = [
                'provider' => (string) $row['provider'],
                'display_name' => (string) ($provider['display_name'] ?? $row['provider']),
                'account_email' => $row['account_email'],
                'created_at' => $row['created_at'],
            ];
        }

        $boundKeys = array_column($bound, 'provider');
        $available = [];
        foreach (ExternalProviderRepository::all(true) as $provider) {
            $key = (string) $provider['provider_key'];
            $available[] = [
                'key' => $key,
                'name' => (string) $provider['display_name'],
                'preset' => (string) $provider['preset'],
                'bound' => in_array($key, $boundKeys, true),
            ];
        }

        Response::json([
            'bound' => $bound,
            'available' => $available,
            'has_password' => UserRepository::hasPassword($user),
        ]);
    }

    public function bindExternal(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $providerKey = $this->request->str('provider');
        $provider = ExternalProviderRepository::find($providerKey);
        if ($provider === null || (int) $provider['enabled'] !== 1) {
            Response::json(['error' => 'provider_not_found'], 404);
            return;
        }

        Logger::audit('external_bind_started', (string) $user['id'], null, $this->request->ip(), ['provider' => $providerKey]);
        Response::json([
            'redirect' => '/auth/' . rawurlencode($providerKey) . '?purpose=bind&return=' . rawurlencode('/account'),
        ]);
    }

    // -----------------------------------------------------------------------
    // Contact email addresses (GitHub-style).
    //
    // Several per account, exactly one primary, only verified ones can become
    // primary. `users.email` mirrors the primary address, which is what the
    // `email` scope and password recovery read.
    // -----------------------------------------------------------------------

    public function emails(): void
    {
        $user = $this->requireUser();
        $userId = (int) $user['id'];

        // A confirmation link that was never followed is recycled, so the list
        // only ever shows addresses whose window is still open. The janitor does
        // the same thing in batches; this just makes the page truthful the moment
        // it is opened.
        EmailRepository::pruneUnconfirmed(null, $userId);

        $items = [];
        foreach (EmailRepository::forUser($userId) as $row) {
            $items[] = [
                'id' => (int) $row['id'],
                'email' => (string) $row['email'],
                'is_primary' => (int) $row['is_primary'] === 1,
                'verified' => (int) $row['verified'] === 1,
                'expires_at' => $row['verify_expires_at'],
                'created_at' => $row['created_at'],
            ];
        }
        Response::json(['items' => $items]);
    }

    public function addEmail(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        if (!Logger::rateLimit('email_add:' . $userId, 10, 3600)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $email = trim($this->request->str('email'));
        $result = EmailRepository::add($userId, $email);
        if (($result['ok'] ?? false) !== true) {
            Response::json(['error' => $result['error'] ?? 'error'], 422);
            return;
        }

        $delivered = false;
        if (!empty($result['token'])) {
            $delivered = EmailRepository::sendVerification($email, (string) $result['token'], (string) $user['username']);
        }
        Logger::audit('email_added', (string) $userId, null, $this->request->ip(), [
            'email' => $email,
            'mail_sent' => $delivered,
        ]);

        Response::json([
            'ok' => true,
            'id' => $result['id'],
            'verification_sent' => $delivered,
        ]);
    }

    /**
     * "发送确认邮件" in the completion form: store the typed address and mail the
     * confirmation link.
     *
     * This is the *only* thing in the completion flow that sends mail (saving the
     * profile never does), which is why it re-issues a fresh link even when one
     * was already pending: pressing the button means "send it now". An address
     * that this account has already confirmed is adopted as the primary one
     * instead, and reported back as `verified` so the form can let the user
     * continue without waiting for a mail.
     *
     * Rate-limited per account (10 requests/hour via `email_verify_send:`), so
     * it cannot be used as a mail relay.
     */
    public function sendVerificationEmail(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        if (!Logger::rateLimit('email_verify_send:' . $userId, 10, 3600)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $email = strtolower(trim($this->request->str('email')));
        $result = EmailRepository::setPrimaryAddress($userId, $email);
        if (($result['ok'] ?? false) !== true) {
            $error = (string) ($result['error'] ?? 'invalid_email');
            Response::json(['error' => $error], $error === 'email_taken' ? 409 : 422);
            return;
        }

        $verified = ($result['verified'] ?? false) === true;
        $delivered = false;
        if (!empty($result['token'])) {
            $delivered = EmailRepository::sendVerification($email, (string) $result['token'], (string) $user['username']);
        }
        Logger::audit('email_verification_sent', (string) $userId, null, $this->request->ip(), [
            'email' => $email,
            'mail_sent' => $delivered,
            'already_verified' => $verified,
        ]);

        Response::json([
            'ok' => true,
            'email' => $email,
            'id' => $result['id'] ?? null,
            'verified' => $verified,
            'verification_sent' => $delivered,
        ]);
    }

    /**
     * Send the confirmation link for one address again.
     *
     * Same address, same rules, a brand new token and a brand new window — that
     * is all "resend" means here. An address whose window had already closed is
     * not resurrected (it was deleted); it is added again from the form.
     */
    public function resendEmail(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        if (!Logger::rateLimit('email_resend:' . $userId, 10, 3600)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $id = (int) $this->request->str('id');
        $row = EmailRepository::findOwned($id, $userId);
        if ($row === null) {
            Response::json(['error' => 'not_found'], 422);
            return;
        }
        if ((int) $row['verified'] === 1) {
            Response::json(['error' => 'already_verified'], 422);
            return;
        }

        $token = EmailRepository::reissueToken($userId, $id);
        if ($token === null) {
            Response::json(['error' => 'not_found'], 422);
            return;
        }

        $delivered = EmailRepository::sendVerification((string) $row['email'], $token, (string) $user['username']);
        Logger::audit('email_verification_resent', (string) $userId, null, $this->request->ip(), [
            'email' => $row['email'],
            'mail_sent' => $delivered,
        ]);

        Response::json(['ok' => true, 'verification_sent' => $delivered]);
    }

    /**
     * A mail server is always configured, so confirming an address can only
     * happen by following the emailed link — there is no self-confirmation
     * shortcut and therefore no endpoint here.
     */

    /**
     * Follow a verification link from the email.
     *
     * GET renders an explicit confirmation form (so automated mail scanners
     * pre-fetching links cannot consume the token); POST verifies CSRF and
     * consumes the token.
     */
    public function verifyEmail(): void
    {
        SessionManager::start();

        if ($this->request->method() !== 'POST') {
            $token = (string) ($this->request->query('token', '') ?? '');
            $row = EmailRepository::findByToken($token);
            if ($row === null) {
                Response::redirect('/login?error=' . rawurlencode('invalid_email_token'));
                return;
            }

            $returnRaw = (string) ($this->request->query('return', '') ?? '');
            $return = $returnRaw !== '' ? $this->safePath($returnRaw) : '';
            $esc = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store');
            echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
                . '<meta name="viewport" content="width=device-width,initial-scale=1">'
                . '<title>确认邮箱地址</title></head>'
                . '<body style="font-family:system-ui,sans-serif;max-width:420px;margin:64px auto;padding:0 16px">'
                . '<h2>确认邮箱地址</h2>'
                . '<p>请点击下方按钮以确认将 <strong>' . $esc((string) $row['email']) . '</strong> 绑定到你的账号。</p>'
                . '<form method="post" action="/account/emails/verify">'
                . '<input type="hidden" name="_csrf" value="' . $esc(Csrf::token()) . '">'
                . '<input type="hidden" name="token" value="' . $esc($token) . '">'
                . ($return !== '' ? '<input type="hidden" name="return" value="' . $esc($return) . '">' : '')
                . '<button type="submit" style="padding:8px 18px;font-size:15px;cursor:pointer">确认邮箱</button>'
                . '</form></body></html>';
            return;
        }

        Csrf::requireValid($this->request->str('_csrf'));

        $token = $this->request->str('token');
        $returnRaw = $this->request->str('return');
        $row = EmailRepository::findByToken($token);
        if ($row === null) {
            Response::redirect('/login?error=' . rawurlencode('invalid_email_token'));
            return;
        }
        $userId = (int) $row['user_id'];
        if (!EmailRepository::verify($userId, $token)) {
            Logger::audit('email_verify_failed', (string) $userId, null, $this->request->ip(), ['email' => $row['email']]);
            Response::redirect('/login?error=' . rawurlencode('invalid_email_token'));
            return;
        }
        Logger::audit('email_verified', (string) $userId, null, $this->request->ip(), ['email' => $row['email']]);

        if ($returnRaw !== '') {
            Response::redirect($this->safePath($returnRaw));
            return;
        }
        if (SessionManager::id() === $userId) {
            Response::redirect('/account?email_verified=1');
            return;
        }
        Response::redirect('/login?notice=' . rawurlencode('Email address confirmed. You can sign in now.'));
    }

    public function primaryEmail(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $userId = (int) $user['id'];
        $id = (int) $this->request->str('id');
        if (!EmailRepository::setPrimary($userId, $id)) {
            Response::json(['error' => 'must_be_verified'], 422);
            return;
        }
        Database::execute(
            'UPDATE password_resets SET used = 1 WHERE user_id = :u AND used = 0',
            ['u' => $userId]
        );
        Logger::audit('email_primary_changed', (string) $userId, null, $this->request->ip(), ['id' => $id]);
        Response::json(['ok' => true]);
    }

    public function removeEmail(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $result = EmailRepository::remove((int) $user['id'], $id);
        if ($result !== 'ok') {
            Response::json(['error' => $result], 422);
            return;
        }
        Logger::audit('email_removed', (string) $user['id'], null, $this->request->ip(), ['id' => $id]);
        Response::json(['ok' => true]);
    }

    // -----------------------------------------------------------------------
    // Mail: the mailboxes an administrator assigned to this account + the app
    // passwords the user can mint for them.
    //
    // Read-only: users cannot create, claim, release or re-prioritise a mailbox.
    // The administrator owns the mail system inventory, so the only thing a user
    // does here is mint and revoke app passwords. Nothing in this flow can lead
    // to mailbox registration.
    // -----------------------------------------------------------------------

    public function mailboxes(): void
    {
        $user = $this->requireUser();
        $userId = (int) $user['id'];

        $items = [];
        $canCreate = false;
        foreach (MailboxRepository::forUser($userId) as $mailbox) {
            $blocker = MailboxRepository::appPasswordBlocker((int) $mailbox['id'], $userId);
            if ($blocker === null) {
                $canCreate = true;
            }
            $items[] = [
                'id' => (int) $mailbox['id'],
                'address' => (string) $mailbox['address'],
                'name' => $mailbox['name'],
                'quota_mb' => $mailbox['quota_mb'] === null ? null : (int) $mailbox['quota_mb'],
                'can_app_password' => $blocker === null,
                'app_password_blocker' => $blocker,
            ];
        }

        Response::json([
            'items' => $items,
            'can_create_app_password' => $canCreate,
        ]);
    }

    public function appPasswords(): void
    {
        $user = $this->requireUser();
        $items = [];
        foreach (MailboxRepository::appPasswords((int) $user['id']) as $row) {
            $items[] = [
                'id' => (int) $row['id'],
                'address' => (string) $row['address'],
                'label' => (string) $row['label'],
                'last_used_at' => $row['last_used_at'],
                'expires_at' => $row['expires_at'],
                'revoked' => (int) $row['revoked'] === 1,
                'created_at' => $row['created_at'],
            ];
        }
        Response::json(['items' => $items]);
    }

    public function createAppPassword(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        // Users may hold as many app passwords as they need (one per device is
        // normal); the limiter only stops scripted spam.
        if (!Logger::rateLimit('app_password:' . $userId, 30, 3600)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $mailboxId = (int) $this->request->str('mailbox_id');
        $label = trim($this->request->str('label'));
        $ttl = (int) $this->request->str('ttl_days');

        $created = MailboxRepository::createAppPassword($mailboxId, $userId, $label, $ttl > 0 ? $ttl : null);
        if ($created === null) {
            Response::json(['error' => 'mailbox_not_available'], 422);
            return;
        }

        Logger::audit('app_password_created', (string) $userId, null, $this->request->ip(), ['mailbox_id' => $mailboxId]);
        // The plaintext password is shown exactly once.
        Response::json(['ok' => true, 'id' => $created['id'], 'password' => $created['password']]);
    }

    public function revokeAppPassword(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        if (!MailboxRepository::revokeAppPassword($id, (int) $user['id'])) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }
        Logger::audit('app_password_revoked', (string) $user['id'], null, $this->request->ip(), ['id' => $id]);
        Response::json(['ok' => true]);
    }

    public function unbindExternal(): void
    {
        $user = $this->requireUser();
        Csrf::requireValid($this->request->str('_csrf'));
        $userId = (int) $user['id'];

        $providerKey = $this->request->str('provider');
        // Prevent standalone accounts (e.g. migrated admins with qq_id = NULL)
        // from locking themselves out by removing their last login method.
        $remaining = array_filter(
            UserRepository::externalAccounts($userId),
            static fn (array $row): bool => (string) $row['provider'] !== $providerKey
        );
        if (empty($user['qq_id']) && empty($user['password_hash']) && count($remaining) === 0) {
            Response::json(['error' => 'last_login_method'], 422);
            return;
        }

        $ok = UserRepository::unlinkExternal($userId, $providerKey);
        Logger::audit('external_account_unbound', (string) $userId, null, $this->request->ip(), ['provider' => $providerKey]);
        Response::json(['ok' => $ok]);
    }
}
