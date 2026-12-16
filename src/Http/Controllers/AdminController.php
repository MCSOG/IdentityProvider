<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\ExternalProviderRepository;
use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Csrf;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\Paging;
use Mcsog\Idp\Support\Roles;
use Mcsog\Idp\Support\UrlPolicy;
use Mcsog\Idp\Support\View;

final class AdminController
{
    public function __construct(private readonly Request $request)
    {
    }

    private function requireAdmin(): array
    {
        $user = SessionManager::user();
        if ($user === null) {
            if ($this->request->isAjax()) {
                Response::json(['error' => 'login_required'], 401);
            } else {
                Response::redirect('/login?return=' . rawurlencode('/admin'));
            }
            exit;
        }
        if (!SessionManager::isAdmin()) {
            if ($this->request->isAjax()) {
                Response::json(['error' => 'forbidden'], 403);
            } else {
                // Normal users have no business in the admin console.
                Response::redirect('/account');
            }
            exit;
        }
        return $user;
    }

    public function dashboard(): void
    {
        $admin = $this->requireAdmin();
        View::render('admin/index', [
            'pageTitle' => '管理后台',
            'pageScript' => 'admin.js',
            // The console needs its own username to refuse self-edits in the user
            // table; the server enforces it too (see updateUser).
            'currentUsername' => (string) $admin['username'],
            'grantChoices' => [
            ['key' => 'authorization_code', 'label' => 'authorization_code', 'hint' => '浏览器/重定向登录（几乎必选）'],
            ['key' => 'refresh_token', 'label' => 'refresh_token', 'hint' => '用户不在场时续期'],
            ['key' => 'urn:ietf:params:oauth:grant-type:device_code', 'label' => 'device_code', 'hint' => 'CLI / 电视类设备登录（RFC 8628）'],
            ['key' => 'password', 'label' => 'password', 'hint' => '资源主密码模式（旧式；仅限机密客户端）'],
            ['key' => 'client_credentials', 'label' => 'client_credentials', 'hint' => '机器对机器，无用户（仅限机密客户端）'],
            ],
            'responseChoices' => [
            ['key' => 'code', 'label' => 'code', 'hint' => '授权码 + PKCE（推荐）'],
            ['key' => 'token', 'label' => 'token', 'hint' => '隐式 access token'],
            ['key' => 'id_token', 'label' => 'id_token', 'hint' => '隐式 OIDC id_token'],
            ['key' => 'id_token token', 'label' => 'id_token token', 'hint' => '隐式 OIDC'],
            ['key' => 'code id_token', 'label' => 'code id_token', 'hint' => '混合模式'],
            ['key' => 'code token', 'label' => 'code token', 'hint' => '混合模式'],
            ['key' => 'code id_token token', 'label' => 'code id_token token', 'hint' => '混合模式'],
            ],
            'defaultGrantTypes' => ClientRepository::DEFAULT_GRANT_TYPES,
            'defaultResponseTypes' => ClientRepository::DEFAULT_RESPONSE_TYPES,
        ], 'app');
    }

    public function stats(): void
    {
        $this->requireAdmin();
        $row = Database::one(
            'SELECT
                (SELECT COUNT(*) FROM clients) AS client_count,
                (SELECT COUNT(*) FROM users) AS user_count,
                (SELECT COUNT(*) FROM oauth_access_tokens WHERE revoked = 0 AND expires_at > :now) AS active_tokens,
                (SELECT COUNT(*) FROM oauth_authorizations WHERE revoked = 0) AS consent_count',
            [':now' => Clock::now()]
        );
        Response::json([
            'client_count' => (int) ($row['client_count'] ?? 0),
            'user_count' => (int) ($row['user_count'] ?? 0),
            'active_tokens' => (int) ($row['active_tokens'] ?? 0),
            'consent_count' => (int) ($row['consent_count'] ?? 0),
        ]);
    }

    public function clients(): void
    {
        $this->requireAdmin();
        $rows = Database::all(
            'SELECT c.*, u.username AS owner_username FROM clients c LEFT JOIN users u ON u.id = c.owner_id ORDER BY c.id DESC'
        );
        $items = array_map(static function (array $row): array {
            return [
                'id' => (int) $row['id'],
                'client_id' => $row['client_id'],
                'name' => $row['name'],
                'type' => $row['type'],
                'redirect_uris' => json_decode((string) $row['redirect_uris'], true) ?: [],
                'allowed_scopes' => Scope::decode($row['scope_allowed'] ?? null),
                'grant_types' => ClientRepository::grantTypes($row),
                'response_types' => ClientRepository::responseTypes($row),
                'require_pkce' => ClientRepository::requiresPkce($row),
                'protocol_version' => ClientRepository::protocolVersion($row),
                'allowed_origins' => ClientRepository::allowedOrigins($row),
                'logout_callback_url' => $row['logout_callback_url'],
                'approved' => (int) $row['approved'] === 1,
                'verified' => (int) $row['verified'] === 1,
                'review_status' => ClientRepository::reviewStatus($row),
                'review_note' => (string) ($row['review_note'] ?? ''),
                'owner_username' => (string) ($row['owner_username'] ?? ''),
                'has_secret' => !empty($row['client_secret_hash']),
                'created_at' => $row['created_at'],
            ];
        }, $rows);
        Response::json(['items' => $items]);
    }

    /** Applications submitted by developers and awaiting review. */
    public function pendingApps(): void
    {
        $this->requireAdmin();
        $rows = Database::all(
            "SELECT c.*, u.username AS owner_username, u.email AS owner_email
             FROM clients c
             LEFT JOIN users u ON u.id = c.owner_id
             WHERE c.review_status = 'pending'
             ORDER BY c.created_at ASC"
        );
        $items = [];
        foreach ($rows as $row) {
            $items[] = [
                'id' => (int) $row['id'],
                'client_id' => (string) $row['client_id'],
                'name' => (string) $row['name'],
                'type' => (string) $row['type'],
                'redirect_uris' => json_decode((string) $row['redirect_uris'], true) ?: [],
                'scopes' => Scope::decode($row['scope_allowed'] ?? null),
                'grant_types' => ClientRepository::grantTypes($row),
                'response_types' => ClientRepository::responseTypes($row),
                'require_pkce' => ClientRepository::requiresPkce($row),
                'logout_callback_url' => (string) ($row['logout_callback_url'] ?? ''),
                'owner_username' => (string) ($row['owner_username'] ?? ''),
                'owner_email' => (string) ($row['owner_email'] ?? ''),
                'config_hash' => self::clientConfigHash($row),
                'created_at' => (string) $row['created_at'],
            ];
        }
        Response::json(['items' => $items]);
    }

    /** Approve or reject a submitted application. */
    public function reviewApp(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $action = $this->request->str('action');
        $note = trim($this->request->str('note'));
        $expectedHash = trim($this->request->str('config_hash'));

        if (!in_array($action, ['approve', 'reject'], true)) {
            Response::json(['error' => 'invalid_action'], 422);
            return;
        }

        $approved = $action === 'approve' ? 1 : 0;
        $outcome = Database::transaction(static function () use ($id, $approved, $note, $expectedHash, $admin): array {
            $client = Database::one('SELECT * FROM clients WHERE id = :id FOR UPDATE', [':id' => $id]);
            if ($client === null) {
                return ['status' => 404, 'error' => 'not_found'];
            }
            if (ClientRepository::reviewStatus($client) !== 'pending') {
                return ['status' => 409, 'error' => 'conflict'];
            }
            if ($expectedHash !== '' && !hash_equals(self::clientConfigHash($client), $expectedHash)) {
                return ['status' => 409, 'error' => 'conflict'];
            }

            Database::update('clients', [
                'approved' => $approved,
                'verified' => $approved,
                'review_status' => $approved === 1 ? 'approved' : 'rejected',
                'review_note' => $note === '' ? null : mb_substr($note, 0, 500),
                'reviewed_by' => (int) $admin['id'],
                'reviewed_at' => Clock::now(),
            ], ['id' => $id]);

            return ['status' => 200, 'client_id' => (string) $client['client_id']];
        });

        if ($outcome['status'] !== 200) {
            Response::json(['error' => $outcome['error']], (int) $outcome['status']);
            return;
        }

        Logger::audit(
            $approved === 1 ? 'client_approved' : 'client_rejected',
            (string) $admin['id'],
            (string) $outcome['client_id'],
            $this->request->ip(),
            ['note' => $note]
        );

        Response::json(['ok' => true, 'review_status' => $approved === 1 ? 'approved' : 'rejected']);
    }

    public function providers(): void
    {
        $this->requireAdmin();
        $items = [];
        foreach (ExternalProviderRepository::all() as $provider) {
            $items[] = [
                'id' => (int) $provider['id'],
                'provider_key' => $provider['provider_key'],
                'preset' => $provider['preset'],
                'display_name' => $provider['display_name'],
                'logo_url' => (string) ($provider['logo_url'] ?? ''),
                'auth_url' => $provider['auth_url'],
                'token_url' => $provider['token_url'],
                'userinfo_url' => $provider['userinfo_url'],
                'client_id' => $provider['client_id'],
                'scope' => $provider['scope'],
                'auth_params' => (string) ($provider['auth_params'] ?? ''),
                'user_id_field' => $provider['user_id_field'],
                'email_field' => $provider['email_field'],
                'name_field' => $provider['name_field'],
                'redirect_uri' => ExternalProviderRepository::redirectUri($provider),
                'enabled' => (int) $provider['enabled'] === 1,
                'has_secret' => !empty($provider['client_secret_enc']),
                // A secret encrypted by the old system is still readable (the
                // old scheme is tried as well), so this only turns false when the
                // value really cannot be decrypted — with the wrong APP_KEY, say.
                // The console marks those rows: after a migration they are the
                // ones that need their client secret typed in again.
                'secret_ok' => empty($provider['client_secret_enc'])
                    || ExternalProviderRepository::secret($provider) !== '',
                'created_at' => $provider['created_at'],
            ];
        }
        Response::json(['items' => $items, 'presets' => ExternalProviderRepository::presets()]);
    }

    public function createProvider(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $preset = strtolower($this->request->str('preset', 'custom'));
        $presetData = ExternalProviderRepository::presets()[$preset] ?? [];

        $key = strtolower(trim($this->request->str('provider_key')));
        if (preg_match('/^[a-z0-9_-]{2,64}$/', $key) !== 1) {
            Response::json(['error' => 'invalid_provider_key'], 422);
            return;
        }
        if (ExternalProviderRepository::find($key) !== null) {
            Response::json(['error' => 'provider_exists'], 409);
            return;
        }

        $pick = function (string $name, string $default = '') use ($presetData): string {
            $value = $this->request->str($name);
            if ($value !== '') {
                return $value;
            }
            return (string) ($presetData[$name] ?? $default);
        };

        $authUrl = $pick('auth_url');
        $tokenUrl = $pick('token_url');
        $userinfoUrl = $pick('userinfo_url');
        $clientId = $this->request->str('client_id');
        $clientSecret = $this->request->str('client_secret');

        if ($authUrl === '' || $tokenUrl === '' || $userinfoUrl === '' || $clientId === '' || $clientSecret === '') {
            Response::json(['error' => 'missing_field'], 422);
            return;
        }
        foreach (['auth_url' => $authUrl, 'token_url' => $tokenUrl, 'userinfo_url' => $userinfoUrl] as $field => $url) {
            if (!UrlPolicy::isAllowedRedirect($url)) {
                Response::json(['error' => 'invalid_url', 'field' => $field], 422);
                return;
            }
        }
        $authParams = ExternalProviderRepository::normalizeAuthParams($this->request->str('auth_params'));
        if ($authParams === false) {
            Response::json(['error' => 'invalid_auth_params_json'], 422);
            return;
        }
        $redirectUri = $this->request->str('redirect_uri');
        if ($redirectUri !== '' && !UrlPolicy::isAllowedRedirect($redirectUri)) {
            Response::json(['error' => 'invalid_redirect_uri'], 422);
            return;
        }

        $logo = ExternalProviderRepository::normalizeLogo($this->request->str('logo_url'));
        if ($logo === false) {
            Response::json(['error' => 'invalid_logo_url'], 422);
            return;
        }

        $id = ExternalProviderRepository::create([
            'provider_key' => $key,
            // Only a preset the repository knows is stored: the value selects
            // the provider-specific code path later on (QQ's GET token call).
            'preset' => array_key_exists($preset, ExternalProviderRepository::presets()) ? $preset : 'custom',
            'display_name' => $pick('display_name', ucfirst($key)),
            'logo_url' => $logo,
            'auth_url' => $authUrl,
            'token_url' => $tokenUrl,
            'userinfo_url' => $userinfoUrl,
            'client_id' => $clientId,
            'client_secret_enc' => Crypto::encrypt($clientSecret, 'external-provider'),
            'scope' => $pick('scope'),
            'auth_params' => $authParams,
            'redirect_uri' => $redirectUri === '' ? null : $redirectUri,
            'user_id_field' => $pick('user_id_field', 'id'),
            'email_field' => $pick('email_field', 'email'),
            'name_field' => $pick('name_field', 'name'),
            'enabled' => 1,
        ]);

        Logger::audit('admin_provider_created', (string) $admin['id'], null, $this->request->ip(), ['provider' => $key]);
        Response::json(['ok' => true, 'id' => $id]);
    }

    public function updateProvider(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $provider = ExternalProviderRepository::findById($id);
        if ($provider === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }

        // A partial update is allowed (the provider table only flips `enabled`),
        // so every field is validated only when the request actually carries it.
        $fields = [];
        foreach (['display_name', 'auth_url', 'token_url', 'userinfo_url', 'client_id', 'scope', 'redirect_uri', 'user_id_field', 'email_field', 'name_field'] as $name) {
            if ($this->request->input($name) !== null) {
                $fields[$name] = $this->request->str($name);
            }
        }
        // Blanking one of these would break every sign-in that uses the
        // provider, so an empty value is refused rather than stored.
        foreach (['display_name', 'auth_url', 'token_url', 'userinfo_url', 'client_id'] as $required) {
            if (array_key_exists($required, $fields) && trim((string) $fields[$required]) === '') {
                Response::json(['error' => 'missing_field', 'field' => $required], 422);
                return;
            }
        }
        foreach (['auth_url', 'token_url', 'userinfo_url'] as $url) {
            if (isset($fields[$url]) && !UrlPolicy::isAllowedRedirect((string) $fields[$url])) {
                Response::json(['error' => 'invalid_url', 'field' => $url], 422);
                return;
            }
        }
        if (isset($fields['redirect_uri']) && trim((string) $fields['redirect_uri']) !== ''
            && !UrlPolicy::isAllowedRedirect((string) $fields['redirect_uri'])) {
            Response::json(['error' => 'invalid_redirect_uri'], 422);
            return;
        }
        // These three name a key in the userinfo response. Empty would mean "look
        // up nothing", so a cleared field falls back to the same default the
        // create path applies.
        foreach (['user_id_field' => 'id', 'email_field' => 'email', 'name_field' => 'name'] as $name => $fallback) {
            if (isset($fields[$name]) && trim((string) $fields[$name]) === '') {
                $fields[$name] = $fallback;
            }
        }
        if ($this->request->input('enabled') !== null) {
            $enabled = $this->request->str('enabled');
            $fields['enabled'] = ($enabled === '1' || $enabled === 'true') ? 1 : 0;
        }
        if ($this->request->input('auth_params') !== null) {
            $authParams = ExternalProviderRepository::normalizeAuthParams($this->request->str('auth_params'));
            if ($authParams === false) {
                Response::json(['error' => 'invalid_auth_params_json'], 422);
                return;
            }
            $fields['auth_params'] = $authParams;
        }
        if ($this->request->input('logo_url') !== null) {
            $logo = ExternalProviderRepository::normalizeLogo($this->request->str('logo_url'));
            if ($logo === false) {
                Response::json(['error' => 'invalid_logo_url'], 422);
                return;
            }
            // An empty field clears the image (`null`), which is also how the
            // login page goes back to a plain text button.
            $fields['logo_url'] = $logo;
        }
        $secret = $this->request->str('client_secret');
        if ($secret !== '') {
            $fields['client_secret_enc'] = Crypto::encrypt($secret, 'external-provider');
        }

        ExternalProviderRepository::update($id, $fields);
        Logger::audit('admin_provider_updated', (string) $admin['id'], null, $this->request->ip(), [
            'provider' => $provider['provider_key'],
            'fields' => array_keys($fields),
        ]);
        Response::json(['ok' => true]);
    }

    public function deleteProvider(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $provider = ExternalProviderRepository::findById($id);
        if ($provider === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }

        ExternalProviderRepository::delete($id);
        Database::execute('DELETE FROM oauth_user_external_accounts WHERE provider = :p', [':p' => $provider['provider_key']]);
        Logger::audit('admin_provider_deleted', (string) $admin['id'], null, $this->request->ip(), ['provider' => $provider['provider_key']]);
        Response::json(['ok' => true]);
    }

    public function createClient(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $validation = ClientRepository::validatePayload([
            'name' => $this->request->str('name'),
            'type' => $this->request->str('type', 'public'),
            'redirect_uris' => $this->request->list('redirect_uris'),
            'allowed_scopes' => $this->request->list('allowed_scopes'),
            'grant_types' => $this->request->list('grant_types'),
            'response_types' => $this->request->list('response_types'),
            'require_pkce' => $this->request->str('require_pkce', 'inherit'),
            'protocol_version' => $this->request->str('protocol_version', ClientRepository::DEFAULT_PROTOCOL_VERSION),
            'allowed_origins' => $this->request->list('allowed_origins'),
            'logout_callback_url' => $this->request->str('logout_callback_url'),
        ], [
            'strictName' => false,
            'maxRedirectUris' => 0,
            'strictScopes' => false,
            'defaultScopes' => ClientRepository::defaultScopes(),
            'validateOrigins' => true,
        ]);
        if (!$validation['ok']) {
            $error = ['error' => $validation['error']];
            if (isset($validation['value'])) {
                $error['value'] = $validation['value'];
            }
            Response::json($error, 422);
            return;
        }
        $data = $validation['data'];

        $clientId = 'c_' . Crypto::randomHex(8);
        $secret = null;
        $id = ClientRepository::create([
            'client_id' => $clientId,
            'name' => $data['name'],
            'type' => $data['type'],
            'redirect_uris' => json_encode($data['redirect_uris']),
            'scope_allowed' => json_encode($data['scopes']),
            'grant_types' => json_encode($data['grant_types']),
            'response_types' => json_encode($data['response_types']),
            'require_pkce' => $data['require_pkce'],
            'protocol_version' => $data['protocol_version'],
            'allowed_origins' => json_encode($data['allowed_origins']),
            'logout_callback_url' => $data['logout_callback_url'] === '' ? null : $data['logout_callback_url'],
            'approved' => 1,
            'verified' => 1,
            // Administrators are management-only, so a client they create is
            // platform-owned rather than owned by their account.
            'owner_id' => null,
        ]);

        if ($data['type'] === 'confidential') {
            $secret = Crypto::token(32);
            ClientRepository::storeSecret($id, $secret);
        }

        Logger::audit('admin_client_created', (string) $admin['id'], $clientId, $this->request->ip());
        Response::json(['ok' => true, 'id' => $id, 'client_id' => $clientId, 'client_secret' => $secret]);
    }

    public function updateClient(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $client = Database::one('SELECT * FROM clients WHERE id = :id', [':id' => $id]);
        if ($client === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }

        $hasName = $this->request->input('name') !== null;
        $hasType = $this->request->input('type') !== null;
        $hasRedirectUris = $this->request->input('redirect_uris') !== null;
        $hasScopes = $this->request->input('allowed_scopes') !== null;
        $hasGrants = $this->request->input('grant_types') !== null;
        $hasResponses = $this->request->input('response_types') !== null;
        $hasPkce = $this->request->input('require_pkce') !== null;
        $hasLogout = $this->request->input('logout_callback_url') !== null;
        $hasProtocol = $this->request->input('protocol_version') !== null;
        $hasOrigins = $this->request->input('allowed_origins') !== null;

        $fields = [];
        // Set only when the scope list really changes, so the grants and the
        // over-scoped tokens can be dealt with once the row is updated.
        $scopeChange = null;
        $targetType = (string) ($client['type'] ?? 'public');

        if ($hasName || $hasType || $hasRedirectUris || $hasScopes || $hasGrants
            || $hasResponses || $hasPkce || $hasLogout || $hasProtocol || $hasOrigins) {
            $existingPkce = ClientRepository::requiresPkce($client);
            $merged = [
                'name' => $hasName ? $this->request->str('name') : (string) $client['name'],
                'type' => $hasType ? $this->request->str('type') : $targetType,
                'redirect_uris' => $hasRedirectUris ? $this->request->list('redirect_uris') : ClientRepository::redirectUris($client),
                'allowed_scopes' => $hasScopes ? $this->request->list('allowed_scopes') : ClientRepository::allowedScopes($client),
                'grant_types' => $hasGrants ? $this->request->list('grant_types') : ClientRepository::grantTypes($client),
                'response_types' => $hasResponses ? $this->request->list('response_types') : ClientRepository::responseTypes($client),
                'require_pkce' => $hasPkce
                    ? $this->request->str('require_pkce', 'inherit')
                    : ($existingPkce === null ? 'inherit' : ($existingPkce ? '1' : '0')),
                'logout_callback_url' => $hasLogout ? $this->request->str('logout_callback_url') : (string) ($client['logout_callback_url'] ?? ''),
                'protocol_version' => $hasProtocol
                    ? $this->request->str('protocol_version', ClientRepository::DEFAULT_PROTOCOL_VERSION)
                    : ClientRepository::protocolVersion($client),
                'allowed_origins' => $hasOrigins ? $this->request->list('allowed_origins') : ClientRepository::allowedOrigins($client),
            ];

            $validation = ClientRepository::validatePayload($merged, [
                'strictName' => false,
                'maxRedirectUris' => 0,
                'strictScopes' => false,
                'defaultScopes' => ClientRepository::defaultScopes(),
                'validateOrigins' => $hasOrigins,
            ]);
            if (!$validation['ok']) {
                $error = ['error' => $validation['error']];
                if (isset($validation['value'])) {
                    $error['value'] = $validation['value'];
                }
                Response::json($error, 422);
                return;
            }
            $data = $validation['data'];
            $targetType = $data['type'];

            if ($hasName) {
                $fields['name'] = $data['name'];
            }
            if ($hasType) {
                $fields['type'] = $data['type'];
                if ($data['type'] === 'public') {
                    $fields['client_secret_hash'] = null;
                    $fields['client_secret_enc'] = null;
                }
            }
            if ($hasRedirectUris) {
                $fields['redirect_uris'] = json_encode($data['redirect_uris']);
            }
            if ($hasScopes) {
                $fields['scope_allowed'] = json_encode($data['scopes']);
                if (!Scope::same($data['scopes'], ClientRepository::allowedScopes($client))) {
                    $scopeChange = $data['scopes'];
                }
            }
            if ($hasGrants) {
                $fields['grant_types'] = json_encode($data['grant_types']);
            }
            if ($hasResponses) {
                $fields['response_types'] = json_encode($data['response_types']);
            }
            if ($hasPkce) {
                $fields['require_pkce'] = $data['require_pkce'];
            }
            if ($hasLogout) {
                $fields['logout_callback_url'] = $data['logout_callback_url'] === '' ? null : $data['logout_callback_url'];
            }
            if ($hasProtocol) {
                $fields['protocol_version'] = $data['protocol_version'];
            }
            if ($hasOrigins) {
                $fields['allowed_origins'] = json_encode($data['allowed_origins']);
            }
        }

        // Validate secret rotation against the target client type BEFORE any
        // database writes so a rejected request leaves no partial changes.
        $rotateSecret = $this->request->str('rotate_secret') === '1';
        if ($rotateSecret && $targetType !== 'confidential') {
            Response::json(['error' => 'not_confidential'], 422);
            return;
        }

        if ($this->request->input('approved') !== null) {
            $approved = $this->request->str('approved') === '1' || $this->request->str('approved') === 'true' ? 1 : 0;
            $fields['approved'] = $approved;
            if ($approved === 1) {
                $fields['verified'] = 1;
                $fields['review_status'] = 'approved';
                $fields['reviewed_by'] = (int) $admin['id'];
                $fields['reviewed_at'] = Clock::now();
            } else {
                $fields['verified'] = 0;
                if (ClientRepository::reviewStatus($client) === 'approved') {
                    $fields['review_status'] = 'rejected';
                    $fields['reviewed_by'] = (int) $admin['id'];
                    $fields['reviewed_at'] = Clock::now();
                }
            }
        }

        $secret = null;
        $revoked = 0;
        if ($fields !== [] || $scopeChange !== null || $rotateSecret) {
            Database::transaction(static function () use ($id, $fields, $scopeChange, $client, $rotateSecret, &$secret, &$revoked): void {
                if ($fields !== []) {
                    Database::update('clients', $fields, ['id' => $id]);
                }
                // A new scope set withdraws what users already consented to: the next
                // sign-in asks again, and a scope the client lost takes effect now
                // instead of when the last token happens to expire.
                if ($scopeChange !== null) {
                    $revoked = ConsentRepository::invalidateForScopeChange((string) $client['client_id'], $scopeChange);
                }
                if ($rotateSecret) {
                    $secret = Crypto::token(32);
                    ClientRepository::storeSecret($id, $secret);
                }
            });
        }

        if ($scopeChange !== null) {
            Logger::audit('admin_client_scopes_changed', (string) $admin['id'], (string) $client['client_id'], $this->request->ip(), [
                'scopes' => $scopeChange,
                'tokens_revoked' => $revoked,
            ]);
        }

        Logger::audit('admin_client_updated', (string) $admin['id'], (string) $client['client_id'], $this->request->ip());
        Response::json(['ok' => true, 'client_secret' => $secret]);
    }

    public function deleteClient(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));
        $clientId = $this->request->str('client_id');
        ClientRepository::delete($clientId);
        Logger::audit('admin_client_deleted', (string) $admin['id'], $clientId, $this->request->ip());
        Response::json(['ok' => true]);
    }

    public function users(): void
    {
        $this->requireAdmin();
        $p = Paging::fromRequest($this->request, 25);
        $total = (int) (Database::one('SELECT COUNT(*) AS c FROM users')['c'] ?? 0);
        $rows = Database::all(
            'SELECT id, username, email, qq_id, role, status, created_at, last_login_at FROM users ORDER BY id DESC'
            . ' LIMIT ' . $p['per_page'] . ' OFFSET ' . $p['offset']
        );
        Response::json(Paging::wrap($rows, $total, $p['page'], $p['per_page']));
    }

    public function updateUser(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        if ($id === (int) $admin['id']) {
            Response::json(['error' => 'cannot_modify_self'], 422);
            return;
        }

        $fields = [];
        $role = $this->request->str('role');
        if ($role !== '') {
            if (!in_array($role, Roles::ASSIGNABLE, true)) {
                Response::json(['error' => 'invalid_role'], 422);
                return;
            }
            $fields['role'] = $role;
        }
        $status = $this->request->str('status');
        if (in_array($status, ['active', 'disabled'], true)) {
            $fields['status'] = $status;
        }

        $mayLoseAdmin = (isset($fields['role']) && !Roles::isAdmin((string) $fields['role']))
            || (isset($fields['status']) && $fields['status'] === 'disabled');

        $outcome = Database::transaction(static function () use ($id, $fields, $mayLoseAdmin): array {
            // Lock active administrator rows in deterministic order before locking
            // the target user so two active admins cannot concurrently demote or
            // disable each other leaving zero active admins (and without deadlocks).
            $activeAdminCount = null;
            if ($mayLoseAdmin) {
                $placeholders = [];
                $params = [':status' => 'active'];
                foreach (Roles::ADMIN_ROLES as $index => $adminRole) {
                    $key = ':role' . $index;
                    $placeholders[] = $key;
                    $params[$key] = $adminRole;
                }
                $activeAdmins = Database::all(
                    'SELECT id FROM users WHERE LOWER(TRIM(role)) IN (' . implode(', ', $placeholders) . ') AND status = :status ORDER BY id ASC FOR UPDATE',
                    $params
                );
                $activeAdminCount = count($activeAdmins);
            }

            $target = Database::one('SELECT id, role, status FROM users WHERE id = :id FOR UPDATE', [':id' => $id]);
            if ($target === null) {
                return ['status' => 404, 'error' => 'not_found'];
            }

            // Single admin tier: every admin is equal, but never remove the last one.
            // `isAdmin()` accepts the legacy `superadmin` alias, so the guard must
            // use it too — otherwise a lone legacy row can be demoted or disabled.
            $losesAdmin = $mayLoseAdmin
                && Roles::isAdmin((string) $target['role'])
                && (string) ($target['status'] ?? 'active') === 'active';
            if ($losesAdmin && ($activeAdminCount ?? 0) <= 1) {
                return ['status' => 409, 'error' => 'last_admin'];
            }

            // Normalise a legacy role on write so the alias slowly disappears.
            if (isset($fields['role'])) {
                $fields['role'] = Roles::normalize((string) $fields['role']);
            }

            if ($fields !== []) {
                Database::update('users', $fields, ['id' => $id]);
            }

            return ['status' => 200, 'fields' => $fields];
        });

        if ($outcome['status'] !== 200) {
            Response::json(['error' => $outcome['error']], (int) $outcome['status']);
            return;
        }

        $written = $outcome['fields'];
        if ($written !== []) {
            if (($written['status'] ?? '') === 'disabled') {
                SessionManager::revokeAllForUser($id);
            }
            Logger::audit('admin_user_updated', (string) $admin['id'], null, $this->request->ip(), ['user_id' => $id, 'fields' => $written]);
        }
        Response::json(['ok' => true]);
    }

    public function audit(): void
    {
        $this->requireAdmin();
        $p = Paging::fromRequest($this->request, 25);
        $total = (int) (Database::one('SELECT COUNT(*) AS c FROM audit_logs')['c'] ?? 0);
        $rows = Database::all(
            'SELECT event_type, actor, client_id, ip, details, created_at FROM audit_logs ORDER BY id DESC'
            . ' LIMIT ' . $p['per_page'] . ' OFFSET ' . $p['offset']
        );
        Response::json(Paging::wrap($rows, $total, $p['page'], $p['per_page']));
    }

    // -----------------------------------------------------------------------
    // Mail inventory: domains + mailboxes. Mailboxes exist only because an
    // administrator creates them and assigns each one to a user; the user then
    // mints app passwords for the ones they own.
    // -----------------------------------------------------------------------

    public function mailboxes(): void
    {
        $this->requireAdmin();

        $items = [];
        foreach (MailboxRepository::allWithOwner() as $row) {
            $items[] = [
                'id' => (int) $row['id'],
                'address' => (string) $row['address'],
                'domain' => (string) $row['domain'],
                'name' => $row['name'],
                'active' => (int) $row['active'] === 1,
                'quota_mb' => $row['quota_mb'] === null ? null : (int) $row['quota_mb'],
                'owner_id' => $row['user_id'] === null ? null : (int) $row['user_id'],
                'owner_username' => $row['owner_username'],
                'admin_assigned' => (int) $row['admin_assigned'] === 1,
                'allow_app_password' => (int) ($row['allow_app_password'] ?? 0) === 1,
                'app_passwords' => (int) ($row['app_passwords'] ?? 0),
            ];
        }

        $domains = [];
        foreach (MailboxRepository::domains() as $domain) {
            $domains[] = [
                'domain' => (string) $domain['domain'],
                'allow_app_password' => (int) $domain['allow_app_password'] === 1,
                'active' => (int) $domain['active'] === 1,
            ];
        }

        Response::json([
            'items' => $items,
            'domains' => $domains,
        ]);
    }

    public function setDomainAppPasswords(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $domain = strtolower(trim($this->request->str('domain')));
        $allow = $this->request->str('allow') === '1';
        if ($domain === '') {
            Response::json(['error' => 'missing_domain'], 422);
            return;
        }
        if (!MailboxRepository::setDomainAppPasswords($domain, $allow)) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }
        Logger::audit('mail_domain_app_passwords_changed', (string) $admin['id'], null, $this->request->ip(), [
            'domain' => $domain,
            'allow' => $allow,
        ]);
        Response::json(['ok' => true]);
    }

    public function createMailbox(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $address = strtolower(trim($this->request->str('address')));
        $name = trim($this->request->str('name'));
        $ownerId = (int) $this->request->str('owner_id');

        if ($address === '') {
            Response::json(['error' => 'missing_address'], 422);
            return;
        }
        // A mailbox must belong to an account: without an owner it could not hold
        // an app password or be signed in to, so the owner is required up front
        // and is written together with the row.
        if ($ownerId <= 0) {
            Response::json(['error' => 'missing_owner'], 422);
            return;
        }
        if (UserRepository::find($ownerId) === null) {
            Response::json(['error' => 'unknown_user'], 422);
            return;
        }

        $id = MailboxRepository::create($address, $name === '' ? null : $name, $ownerId);
        if ($id === null) {
            Response::json(['error' => 'invalid_or_duplicate_address'], 422);
            return;
        }

        Logger::audit('mailbox_created', (string) $admin['id'], null, $this->request->ip(), [
            'address' => $address,
            'user_id' => $ownerId,
        ]);
        Response::json(['ok' => true, 'id' => $id]);
    }

    public function assignMailbox(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $ownerId = (int) $this->request->str('owner_id');

        if ($ownerId <= 0) {
            Response::json(['error' => 'missing_owner'], 422);
            return;
        }
        if (UserRepository::find($ownerId) === null) {
            Response::json(['error' => 'unknown_user'], 422);
            return;
        }

        $previous = MailboxRepository::find($id);
        $previousOwner = $previous === null || $previous['user_id'] === null ? null : (int) $previous['user_id'];

        $result = MailboxRepository::assign($id, $ownerId);
        if ($result !== 'ok') {
            Response::json(['error' => $result], 422);
            return;
        }

        Logger::audit('mailbox_assigned', (string) $admin['id'], null, $this->request->ip(), [
            'mailbox_id' => $id,
            'user_id' => $ownerId,
            'previous_user_id' => $previousOwner,
        ]);
        // Assignment is what unlocks app passwords for this mailbox.
        Response::json(['ok' => true, 'admin_assigned' => true]);
    }

    public function deleteMailbox(): void
    {
        $admin = $this->requireAdmin();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        if (!MailboxRepository::delete($id)) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }
        Logger::audit('mailbox_deleted', (string) $admin['id'], null, $this->request->ip(), ['mailbox_id' => $id]);
        Response::json(['ok' => true]);
    }

    /**
     * Deterministic hash of a client's security-relevant configuration so a
     * reviewer can bind approval to the exact configuration they inspected.
     *
     * @param array<string, mixed> $client
     */
    private static function clientConfigHash(array $client): string
    {
        $payload = [
            'type' => (string) ($client['type'] ?? 'public'),
            'redirect_uris' => ClientRepository::redirectUris($client),
            'scope_allowed' => ClientRepository::allowedScopes($client),
            'grant_types' => ClientRepository::grantTypes($client),
            'response_types' => ClientRepository::responseTypes($client),
            'logout_callback_url' => (string) ($client['logout_callback_url'] ?? ''),
        ];
        return hash('sha256', (string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}
