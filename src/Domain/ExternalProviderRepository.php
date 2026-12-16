<?php
declare(strict_types=1);

namespace Mcsog\Idp\Domain;

use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Http;
use Mcsog\Idp\Support\Logger;

/**
 * Third-party OAuth2 identity providers (GitHub, Google, Microsoft, QQ, custom).
 */
final class ExternalProviderRepository
{
    /**
     * QQ's openid endpoint. The openid is QQ's only stable user id and it is
     * not part of the profile response, so it needs its own request.
     */
    private const QQ_OPENID_URL = 'https://graph.qq.com/oauth2.0/me';

    /** Reserved OAuth/OIDC authorization parameters that custom auth_params may never set. */
    private const RESERVED_AUTH_PARAMS = [
        'client_id',
        'redirect_uri',
        'response_type',
        'state',
        'scope',
        'code_challenge',
        'code_challenge_method',
    ];

    /** @var array<string, array<string, string>> */
    public const PRESETS = [
        'github' => [
            'display_name' => 'GitHub',
            'auth_url' => 'https://github.com/login/oauth/authorize',
            'token_url' => 'https://github.com/login/oauth/access_token',
            'userinfo_url' => 'https://api.github.com/user',
            'scope' => 'read:user user:email',
            'user_id_field' => 'id',
            'email_field' => 'email',
            'name_field' => 'name',
        ],
        'google' => [
            'display_name' => 'Google',
            'auth_url' => 'https://accounts.google.com/o/oauth2/v2/auth',
            'token_url' => 'https://oauth2.googleapis.com/token',
            'userinfo_url' => 'https://openidconnect.googleapis.com/v1/userinfo',
            'scope' => 'openid email profile',
            'user_id_field' => 'sub',
            'email_field' => 'email',
            'name_field' => 'name',
        ],
        'microsoft' => [
            'display_name' => 'Microsoft',
            'auth_url' => 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
            'token_url' => 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
            'userinfo_url' => 'https://graph.microsoft.com/oidc/userinfo',
            'scope' => 'openid email profile',
            'user_id_field' => 'sub',
            'email_field' => 'email',
            'name_field' => 'name',
        ],
        // QQ Connect. Its OAuth2 deviates from RFC 6749 in ways `exchangeCode()`
        // and `fetchQqProfile()` handle explicitly: the token endpoint is a GET
        // (`fmt=json` turns the default form body into JSON), the user id is an
        // openid fetched separately, and the profile is a `ret`/`msg` envelope.
        // `scope` is a comma-separated list of OpenAPI names, not of claims.
        'qq' => [
            'display_name' => 'QQ',
            'auth_url' => 'https://graph.qq.com/oauth2.0/authorize',
            'token_url' => 'https://graph.qq.com/oauth2.0/token',
            'userinfo_url' => 'https://graph.qq.com/user/get_user_info',
            'scope' => 'get_user_info',
            'user_id_field' => 'openid',
            'email_field' => 'email',
            'name_field' => 'nickname',
        ],
    ];

    /** @return array<string, array<string, string>> */
    public static function presets(): array
    {
        return self::PRESETS;
    }

    /** @return list<array<string, mixed>> */
    public static function all(bool $onlyEnabled = false): array
    {
        $sql = 'SELECT * FROM oauth_external_providers';
        if ($onlyEnabled) {
            $sql .= ' WHERE enabled = 1';
        }
        $sql .= ' ORDER BY display_name ASC';
        return Database::all($sql);
    }

    /** @return array<string, mixed>|null */
    public static function find(string $providerKey): ?array
    {
        return Database::one('SELECT * FROM oauth_external_providers WHERE provider_key = :k', [':k' => $providerKey]);
    }

    /** @return array<string, mixed>|null */
    public static function findById(int $id): ?array
    {
        return Database::one('SELECT * FROM oauth_external_providers WHERE id = :id', [':id' => $id]);
    }

    public static function secret(array $provider): string
    {
        $enc = (string) ($provider['client_secret_enc'] ?? '');
        if ($enc === '') {
            return '';
        }
        // Returns '' when APP_KEY changed after the secret was stored.
        return Crypto::decrypt($enc, 'external-provider');
    }

    /**
     * The exact redirect URI sent to (and registered with) the upstream provider.
     *
     * A per-provider override wins. The default points at *this* application's
     * own callback, next to the URL that starts the flow (`/auth/<key>`), so a
     * setup has one obvious URL to register per provider. The admin table shows
     * it for every provider.
     */
    public static function redirectUri(array $provider): string
    {
        $custom = trim((string) ($provider['redirect_uri'] ?? ''));
        if ($custom !== '') {
            return $custom;
        }

        // The provider key is immutable once created, so the URL never moves.
        // The callback itself does not read the key (`state` decides which
        // provider is being completed), so a row without one still resolves.
        $key = trim((string) ($provider['provider_key'] ?? ''));

        return base_url('auth/' . ($key === '' ? 'external' : $key) . '/callback');
    }

    /**
     * Normalise the extra authorize parameters of a provider.
     *
     * They are appended to the authorize URL (see `buildAuthorizeUrl()`) so a
     * provider that needs something beyond the standard `response_type` /
     * `client_id` — Google's `access_type=offline`, an `hd` restriction — can be
     * configured without a code change. The column is JSON, so the caller hands
     * us the raw text of a JSON object: `''` means "none", invalid JSON is
     * reported as `false`.
     *
     * @return string|false|null JSON string, null when empty, false on invalid input
     */
    public static function normalizeAuthParams(string $raw): string|false|null
    {
        if (trim($raw) === '') {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return false;
        }
        foreach ($decoded as $key => $value) {
            if (!is_string($key) || !is_scalar($value)) {
                return false;
            }
            if (in_array(strtolower($key), self::RESERVED_AUTH_PARAMS, true)) {
                return false;
            }
        }
        return json_encode($decoded, JSON_UNESCAPED_UNICODE);
    }

    /**
     * Normalise the login-button image of a provider.
     *
     * Some providers publish the button artwork and require it to be used as-is
     * (QQ Connect is one), so this holds either a same-site path — the operator
     * drops the official file into `public/assets/icons/` — or an absolute
     * `https://` URL. Anything else is refused rather than stored: a
     * protocol-relative `//host/x.png` would point at another origin, and
     * `javascript:` / `data:` have no business reaching an `<img src>`.
     *
     * @return string|false|null the value, false when invalid, null when empty
     */
    public static function normalizeLogo(string $raw): string|false|null
    {
        $logo = trim($raw);
        if ($logo === '') {
            return null;
        }
        if (str_starts_with($logo, '/')) {
            if (str_starts_with($logo, '//') || str_contains($logo, '..')) {
                return false;
            }
            return $logo;
        }
        $parts = parse_url($logo);
        // http is refused as well: the page is https, so the browser would
        // block the image as mixed content (the CSP allows https images only).
        if ($parts === false || ($parts['scheme'] ?? '') !== 'https' || empty($parts['host'])) {
            return false;
        }

        return $logo;
    }

    /** @param array<string, mixed> $data */
    public static function create(array $data): int
    {
        return Database::insert('oauth_external_providers', array_merge([
            'preset' => 'custom',
            'scope' => '',
            'auth_params' => null,
            'redirect_uri' => null,
            'logo_url' => null,
            'user_id_field' => 'id',
            'email_field' => 'email',
            'name_field' => 'name',
            'enabled' => 1,
            // Shown in the console: written here rather than by a column default.
            'created_at' => Clock::now(),
            'updated_at' => Clock::now(),
        ], $data));
    }

    /** @param array<string, mixed> $data */
    public static function update(int $id, array $data): void
    {
        if ($data === []) {
            return;
        }
        $data['updated_at'] = Clock::now();
        Database::update('oauth_external_providers', $data, ['id' => $id]);
    }

    public static function delete(int $id): void
    {
        Database::delete('oauth_external_providers', ['id' => $id]);
    }

    public static function buildAuthorizeUrl(array $provider, string $redirectUri, string $state): string
    {
        $params = [];

        // Apply custom auth_params first (stripping reserved OAuth keys), then
        // merge generated security parameters on top so they can never be overwritten.
        $extra = json_decode((string) ($provider['auth_params'] ?? '[]'), true);
        if (is_array($extra)) {
            foreach ($extra as $key => $value) {
                if (is_string($key) && is_scalar($value)
                    && !in_array(strtolower($key), self::RESERVED_AUTH_PARAMS, true)) {
                    $params[$key] = (string) $value;
                }
            }
        }

        // Provider-specific quirks.
        $preset = (string) ($provider['preset'] ?? 'custom');
        if ($preset === 'microsoft' && !isset($params['response_mode'])) {
            $params['response_mode'] = 'query';
        }
        if ($preset === 'google') {
            $params['prompt'] = $params['prompt'] ?? 'select_account';
        }

        $params = array_merge($params, [
            'response_type' => 'code',
            'client_id' => (string) $provider['client_id'],
            'redirect_uri' => $redirectUri,
            'scope' => (string) ($provider['scope'] ?? ''),
            'state' => $state,
        ]);

        $params = array_filter($params, static fn ($value): bool => $value !== '' && $value !== null);
        $separator = str_contains((string) $provider['auth_url'], '?') ? '&' : '?';
        return (string) $provider['auth_url'] . $separator . http_build_query($params);
    }

    /**
     * Exchange the authorization code for an access token.
     *
     * Every preset but QQ follows RFC 6749: POST a form body to the token
     * endpoint. **QQ is the exception** — `graph.qq.com/oauth2.0/token` is a GET
     * whose parameters belong in the query string, and it answers
     * `access_token=…&expires_in=…&refresh_token=…` (x-www-form-urlencoded)
     * unless `fmt=json` asks for JSON. `need_openid=1` makes the same call
     * return the openid, which saves a round trip later on.
     *
     * @return array<string, mixed>|null
     */
    public static function exchangeCode(array $provider, string $code, string $redirectUri): ?array
    {
        if (self::isQq($provider)) {
            $url = (string) $provider['token_url'] . '?' . http_build_query([
                'grant_type' => 'authorization_code',
                'client_id' => (string) $provider['client_id'],
                'client_secret' => self::secret($provider),
                'code' => $code,
                'redirect_uri' => $redirectUri,
                'fmt' => 'json',
                'need_openid' => '1',
            ]);

            $data = Http::getJson($url);
            if (!is_array($data) || empty($data['access_token'])) {
                // Failures come back as `error`/`error_description` pairs. The
                // response itself is never logged: a success carries the token.
                Logger::file('external_token_error', [
                    'provider' => (string) ($provider['provider_key'] ?? ''),
                    'error' => (string) ($data['error'] ?? 'unreadable_response'),
                    'description' => (string) ($data['error_description'] ?? ''),
                ]);
                return null;
            }

            return $data;
        }

        return Http::postForm((string) $provider['token_url'], [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'client_id' => (string) $provider['client_id'],
            'client_secret' => self::secret($provider),
        ]);
    }

    /**
     * Fetch and normalise the upstream profile.
     *
     * `email_verified` reflects what the provider asserts. It is `false` when
     * the provider says nothing, and the caller must not treat an unverified
     * address as proof of identity.
     *
     * @param array<string, mixed> $tokenData the token endpoint's payload, for
     *        presets whose identity is not in the profile (QQ's `openid`)
     * @return array{id: string, email: ?string, email_verified: bool, name: ?string, avatar: ?string, raw: array<string, mixed>}|null
     */
    public static function fetchProfile(array $provider, string $accessToken, array $tokenData = []): ?array
    {
        if (self::isQq($provider)) {
            return self::fetchQqProfile($provider, $accessToken, $tokenData);
        }

        $headers = [
            'Authorization: Bearer ' . $accessToken,
            'Accept: application/json',
        ];
        $data = Http::getJson((string) $provider['userinfo_url'], $headers);
        if ($data === null) {
            return null;
        }

        $idField = (string) (($provider['user_id_field'] ?? '') !== '' ? $provider['user_id_field'] : 'id');
        $emailField = (string) (($provider['email_field'] ?? '') !== '' ? $provider['email_field'] : 'email');
        $nameField = (string) (($provider['name_field'] ?? '') !== '' ? $provider['name_field'] : 'name');

        $id = $data[$idField] ?? ($data['sub'] ?? ($data['id'] ?? ''));
        $email = $data[$emailField] ?? ($data['email'] ?? null);
        $name = $data[$nameField] ?? ($data['name'] ?? null);
        $avatar = $data['picture'] ?? ($data['avatar_url'] ?? ($data['avatar'] ?? null));
        $emailVerified = self::assertsVerifiedEmail($data, $provider, is_scalar($email) ? (string) $email : null);

        // GitHub hides the primary email unless the user:email scope was granted.
        if (($provider['preset'] ?? '') === 'github' && (empty($email))) {
            $emails = Http::getJson('https://api.github.com/user/emails', $headers);
            if (is_array($emails)) {
                foreach ($emails as $candidate) {
                    if (is_array($candidate) && !empty($candidate['primary']) && !empty($candidate['verified'])) {
                        $email = $candidate['email'];
                        $emailVerified = true;
                        break;
                    }
                }
                if (empty($email)) {
                    foreach ($emails as $candidate) {
                        if (is_array($candidate) && !empty($candidate['verified'])) {
                            $email = $candidate['email'];
                            $emailVerified = true;
                            break;
                        }
                    }
                }
                // An address the provider did not mark verified is still usable
                // for display, but must not be treated as verified.
                if (empty($email)) {
                    foreach ($emails as $candidate) {
                        if (is_array($candidate) && !empty($candidate['email'])) {
                            $email = $candidate['email'];
                            break;
                        }
                    }
                }
            }
        }

        if (is_array($id) || $id === '') {
            return null;
        }

        return [
            'id' => (string) $id,
            'email' => $email === null || is_array($email) ? null : (string) $email,
            'email_verified' => $emailVerified && !empty($email),
            'name' => $name === null || is_array($name) ? null : (string) $name,
            'avatar' => $avatar === null || is_array($avatar) ? null : (string) $avatar,
            'raw' => $data,
        ];
    }

    /**
     * The QQ Connect profile.
     *
     * Two deviations from the generic path:
     *
     *  - The identity is an **openid**, which no profile endpoint returns.
     *    The token call is asked for it (`need_openid=1`); when that is missing —
     *    older applications, a provider that ignores the parameter — the
     *    documented endpoint `graph.qq.com/oauth2.0/me` is called with
     *    `fmt=json`, which turns its `callback( {...} );` answer into plain JSON.
     *  - `get_user_info` wants three query parameters (`access_token`,
     *    `oauth_consumer_key`, `openid`) instead of a bearer header, and wraps
     *    its answer in `ret`/`msg`: a non-zero `ret` is a failure even though the
     *    HTTP status is 200.
     *
     * There is no e-mail address anywhere in the QQ flow, so an account is only
     * ever matched through an existing binding.
     *
     * @param array<string, mixed> $tokenData
     * @return array{id: string, email: null, email_verified: false, name: ?string, avatar: ?string, raw: array<string, mixed>}|null
     */
    private static function fetchQqProfile(array $provider, string $accessToken, array $tokenData): ?array
    {
        $openid = trim((string) ($tokenData['openid'] ?? ''));
        if ($openid === '') {
            $me = Http::getJson(self::QQ_OPENID_URL . '?' . http_build_query([
                'access_token' => $accessToken,
                'fmt' => 'json',
            ]));
            $openid = is_array($me) ? trim((string) ($me['openid'] ?? '')) : '';
        }
        if ($openid === '') {
            Logger::file('external_profile_error', [
                'provider' => (string) ($provider['provider_key'] ?? ''),
                'step' => 'openid',
            ]);
            return null;
        }

        $info = Http::getJson((string) $provider['userinfo_url'] . '?' . http_build_query([
            'access_token' => $accessToken,
            'oauth_consumer_key' => (string) $provider['client_id'],
            'openid' => $openid,
        ]));
        if (!is_array($info) || (int) ($info['ret'] ?? -1) !== 0) {
            Logger::file('external_profile_error', [
                'provider' => (string) ($provider['provider_key'] ?? ''),
                'step' => 'userinfo',
                'ret' => (string) ($info['ret'] ?? ''),
                'msg' => (string) ($info['msg'] ?? ''),
            ]);
            return null;
        }

        $avatar = $info['figureurl_qq_2'] ?? $info['figureurl_2'] ?? $info['figureurl_qq_1'] ?? ($info['figureurl'] ?? null);
        $name = $info['nickname'] ?? null;

        return [
            'id' => $openid,
            'email' => null,
            'email_verified' => false,
            'name' => is_scalar($name) ? (string) $name : null,
            // QQ documents these as http://, and an http image is dropped by the
            // https page (mixed content, and the CSP allows https images only).
            'avatar' => is_scalar($avatar) ? self::httpsUrl((string) $avatar) : null,
            'raw' => $info,
        ];
    }

    private static function isQq(array $provider): bool
    {
        return (string) ($provider['preset'] ?? '') === 'qq';
    }

    /** Upgrade a provider-supplied http URL to https (same host, no redirect). */
    private static function httpsUrl(string $url): string
    {
        return str_starts_with($url, 'http://') ? 'https://' . substr($url, 7) : $url;
    }

    /**
     * Does the provider assert that the returned address is verified?
     *
     * Only an explicit affirmative claim counts. Providers that return `false`,
     * empty strings/arrays, or omit the field are treated as "not verified".
     *
     * @param array<string, mixed> $data
     * @param array<string, mixed> $provider
     */
    private static function assertsVerifiedEmail(array $data, array $provider, ?string $email = null): bool
    {
        $key = (string) (($provider['email_verified_field'] ?? '') !== '' ? $provider['email_verified_field'] : 'email_verified');
        $value = $data[$key] ?? null;
        if ($value === true || $value === 1 || $value === '1' || $value === 'true') {
            return true;
        }
        // Microsoft/Azure AD may report verified primary email(s) under `verified_primary_email`.
        if (($provider['preset'] ?? '') === 'microsoft') {
            if (($data['email_verified'] ?? null) === true) {
                return true;
            }
            $vpe = $data['verified_primary_email'] ?? null;
            if ($vpe === true) {
                return true;
            }
            $targetEmail = $email !== null ? trim($email) : '';
            if (is_string($vpe)) {
                $vpe = trim($vpe);
                if ($vpe === '') {
                    return false;
                }
                return $targetEmail !== ''
                    ? strcasecmp($vpe, $targetEmail) === 0
                    : filter_var($vpe, FILTER_VALIDATE_EMAIL) !== false;
            }
            if (is_array($vpe)) {
                if ($vpe === []) {
                    return false;
                }
                foreach ($vpe as $item) {
                    if (!is_string($item)) {
                        continue;
                    }
                    $candidate = trim($item);
                    if ($candidate === '') {
                        continue;
                    }
                    if ($targetEmail !== '' && strcasecmp($candidate, $targetEmail) === 0) {
                        return true;
                    }
                    if ($targetEmail === '' && filter_var($candidate, FILTER_VALIDATE_EMAIL) !== false) {
                        return true;
                    }
                }
                return false;
            }
        }

        return false;
    }
}
