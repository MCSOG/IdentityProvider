<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\LoginRequestRepository;
use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Domain\ProfileCompleteness;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\View;

/**
 * The authorization endpoint.
 *
 * OAuth 2.0 and OAuth 2.1 share these endpoints: which rules apply is decided by
 * the client's `protocol_version` (Admin → Applications), not by the path.
 *
 * OAuth 2.0 (default) response types:
 *   code
 *   token                                        (implicit)
 *   id_token                                     (OpenID Connect implicit)
 *   id_token token                               (OpenID Connect implicit)
 *   code id_token                                (OpenID Connect hybrid)
 *   code token                                   (hybrid)
 *   code id_token token                          (OpenID Connect hybrid)
 *
 * OAuth 2.1 restricts this to `code` and requires PKCE (S256).
 *
 * Flow:
 *   1. validate client / redirect_uri / response_type / PKCE
 *   2. no IdP session              -> /login?return=<here>
 *   3. scopes need missing data    -> /account?complete=1
 *   4. scopes not consented yet    -> consent screen
 *   5. issue the code and/or tokens
 */
final class AuthorizationServer
{
    /**
     * @param string|null $profile force a protocol profile instead of following
     *                             the client's setting (used internally when the
     *                             profile is already resolved)
     */
    public function __construct(
        private readonly Request $request,
        private readonly ?string $profile = null
    ) {
    }

    public function authorize(): void
    {
        $clientId = $this->request->str('client_id');
        $redirectUri = $this->request->str('redirect_uri');
        $responseType = trim($this->request->str('response_type'));
        $state = $this->request->str('state');
        $scopeRaw = $this->request->str('scope');
        $codeChallenge = $this->request->str('code_challenge');
        $codeChallengeMethod = $this->request->str('code_challenge_method');
        $nonce = $this->request->str('nonce');
        $prompt = $this->request->str('prompt');
        $responseMode = strtolower(trim($this->request->str('response_mode')));

        $client = ClientRepository::find($clientId);
        if ($client === null) {
            $this->fatalError('invalid_client', '缺少 client_id 或客户端不存在。');
            return;
        }

        // redirect_uri must be validated *before* we ever redirect anywhere.
        if (!ClientRepository::redirectUriAllowed($client, $redirectUri)) {
            Logger::audit('authorize_invalid_redirect', null, $clientId, $this->request->ip(), ['redirect_uri' => $redirectUri]);
            $this->fatalError('invalid_request', '该回调地址未在此客户端注册。');
            return;
        }

        if (!ClientRepository::isApproved($client)) {
            $this->errorRedirect($redirectUri, 'unauthorized_client', 'This client has not been approved yet.', $state);
            return;
        }

        if (!in_array($responseMode, ['', 'query', 'fragment', 'form_post'], true)) {
            $this->errorRedirect($redirectUri, 'invalid_request', 'Unsupported response_mode: ' . $responseMode . '.', $state);
            return;
        }

        // OIDC Core 3.1.2.1: `prompt` is a space-delimited list of values.
        // `none` asks for zero user interaction and must stand alone.
        $promptRaw = trim($prompt);
        $prompts = $promptRaw === '' ? [] : array_values(array_unique(preg_split('/\s+/', $promptRaw) ?: []));
        foreach ($prompts as $value) {
            if (!in_array($value, ['none', 'login', 'consent', 'select_account'], true)) {
                $this->errorRedirect($redirectUri, 'invalid_request', 'Unsupported prompt value: ' . $value . '.', $state);
                return;
            }
        }
        if (in_array('none', $prompts, true) && count($prompts) > 1) {
            $this->errorRedirect($redirectUri, 'invalid_request', 'prompt=none must not be combined with other values.', $state);
            return;
        }
        $silent = in_array('none', $prompts, true);
        // `select_account` asks the IdP to prompt for which account to use. This
        // server has one identity per browser session and no account switcher,
        // so the honest way to honour it is to authenticate again.
        $forceLogin = in_array('login', $prompts, true) || in_array('select_account', $prompts, true);
        $forceConsent = in_array('consent', $prompts, true);

        // max_age: the client demands an authentication newer than N seconds.
        $maxAgeRaw = trim($this->request->str('max_age'));
        if ($maxAgeRaw !== '' && !ctype_digit($maxAgeRaw)) {
            $this->errorRedirect($redirectUri, 'invalid_request', 'max_age must be a non-negative integer.', $state);
            return;
        }
        $maxAge = $maxAgeRaw === '' ? null : (int) $maxAgeRaw;

        $types = $this->parseResponseType($responseType);
        $profile = ClientRepository::profileFor($client, $this->profile);
        $typeError = $this->validateResponseType($types, $profile);
        if ($typeError !== null) {
            $this->errorRedirect($redirectUri, 'unsupported_response_type', $typeError, $state);
            return;
        }
        // Each client declares which response types it may use.
        if (!ClientRepository::allowsResponseType($client, $types)) {
            Logger::audit('authorize_response_type_denied', null, $clientId, $this->request->ip(), [
                'response_type' => $responseType,
            ]);
            $this->errorRedirect($redirectUri, 'unauthorized_client', 'This client may not use response_type=' . $responseType . '.', $state, $responseMode, $types);
            return;
        }

        // Enforce PKCE ONLY when response_type includes `code`.
        if (in_array('code', $types, true)) {
            $pkceError = $this->validatePkce($client, $profile, $codeChallenge, $codeChallengeMethod);
            if ($pkceError !== null) {
                $this->errorRedirect($redirectUri, 'invalid_request', $pkceError, $state, $responseMode, $types);
                return;
            }
        }

        $scopes = Scope::normalize(Scope::parse($scopeRaw), ClientRepository::allowedScopes($client));
        if ($scopes === []) {
            $this->errorRedirect($redirectUri, 'invalid_scope', 'No requested scope is permitted for this client.', $state, $responseMode, $types);
            return;
        }

        // OIDC: an id_token needs the openid scope, and implicit/hybrid needs a nonce.
        if (in_array('id_token', $types, true)) {
            if (!Scope::has($scopes, 'openid')) {
                $this->errorRedirect($redirectUri, 'invalid_request', 'The openid scope is required to request an id_token.', $state, $responseMode, $types);
                return;
            }
            if ($nonce === '') {
                $this->errorRedirect($redirectUri, 'invalid_request', 'nonce is required when requesting an id_token.', $state, $responseMode, $types);
                return;
            }
        }

        $user = SessionManager::user();
        if ($user !== null && $maxAge !== null) {
            $authTime = SessionManager::currentAuthTime();
            if ($authTime === null || time() - $authTime > $maxAge) {
                $forceLogin = true;
                Logger::audit('authorize_max_age_exceeded', (string) ($user['id'] ?? ''), $clientId, $this->request->ip(), ['max_age' => $maxAge]);
            }
        }

        if ($user === null || $forceLogin) {
            // prompt=none promises the client that nothing will be rendered, so
            // an interaction that would be needed is reported as an error.
            if ($silent) {
                $this->errorRedirect($redirectUri, 'login_required', 'No active sign-in session and prompt=none was requested.', $state, $responseMode, $types);
                return;
            }
            // Preserve the request (including max_age) and come back after login.
            // Drop `login`/`select_account` from `prompt` so we do not loop,
            // while keeping `consent` if requested alongside them.
            $params = $this->authorizeParamsFromRequest();
            if ($forceLogin && isset($params['prompt'])) {
                $remainingPrompts = array_values(array_diff($prompts, ['login', 'select_account']));
                if ($remainingPrompts === []) {
                    unset($params['prompt']);
                } else {
                    $params['prompt'] = implode(' ', $remainingPrompts);
                }
            }
            $return = '/oauth/authorize?' . http_build_query($params);
            $loginQuery = $user !== null
                ? ['reauth' => '1', 'return' => $return]
                : ['return' => $return];
            Response::redirect('/login?' . http_build_query($loginQuery));
            return;
        }

        $userId = (int) $user['id'];

        // Accounts start out as a bare QQ identity (no password, no email).
        // If a requested scope needs data we do not have yet, collect it now
        // instead of showing a consent screen the user cannot meaningfully act on.
        $missing = ProfileCompleteness::missing($user, $scopes);
        if ($missing !== []) {
            if ($silent) {
                $this->errorRedirect($redirectUri, 'interaction_required', 'The account is missing profile data the requested scopes need.', $state, $responseMode, $types);
                return;
            }
            $this->requireProfile($client, $missing, $this->authorizeParamsFromRequest());
            return;
        }

        // `mail` is bound to one of the mailboxes an administrator assigned to
        // this account and is chosen by the user on the consent screen below.
        $mailboxes = Scope::has($scopes, 'mail') ? MailboxRepository::forUser($userId) : [];
        if (Scope::has($scopes, 'mail') && $mailboxes === []) {
            Logger::audit('authorize_no_mailbox', (string) $userId, (string) $client['client_id'], $this->request->ip());
            $this->errorRedirect($redirectUri, 'access_denied', 'No mailbox has been assigned to this account.', $state, $responseMode, $types);
            return;
        }

        $granted = ConsentRepository::grantedScopes($userId, (string) $client['client_id']);
        $needsConsent = $forceConsent || !ConsentRepository::covers($scopes, $granted);

        if ($needsConsent) {
            if ($silent) {
                $this->errorRedirect($redirectUri, 'consent_required', 'The requested scopes have not been granted yet and prompt=none was requested.', $state, $responseMode, $types);
                return;
            }
            $this->renderConsent(
                $client,
                $user,
                $scopes,
                $types,
                $redirectUri,
                $state,
                $responseType,
                $codeChallenge,
                $codeChallengeMethod,
                $nonce,
                $responseMode,
                $profile,
                $mailboxes
            );
            return;
        }

        // An existing grant is about to sign the user in: keep it fresh, so
        // CONSENT_TTL only expires applications nobody actually uses.
        ConsentRepository::touch($userId, (string) $client['client_id']);

        $this->complete(
            $client,
            $userId,
            $scopes,
            $types,
            $redirectUri,
            $state,
            $responseType,
            $codeChallenge,
            $codeChallengeMethod,
            $nonce,
            $responseMode,
            $this->resolveMailAddress($userId, $scopes, ''),
            $profile
        );
    }

    public function decision(): void
    {
        \Mcsog\Idp\Support\Csrf::requireValid($this->request->str('_csrf'));

        SessionManager::start();
        $txId = $this->request->str('consent_tx');
        $txMap = isset($_SESSION['oauth_consent_tx']) && is_array($_SESSION['oauth_consent_tx'])
            ? $_SESSION['oauth_consent_tx']
            : [];
        $now = time();
        foreach ($txMap as $k => $entry) {
            if (!is_array($entry) || (int) ($entry['exp'] ?? 0) < $now) {
                unset($txMap[$k]);
            }
        }
        $tx = ($txId !== '' && isset($txMap[$txId]) && is_array($txMap[$txId])) ? $txMap[$txId] : null;
        unset($txMap[$txId]);
        $_SESSION['oauth_consent_tx'] = $txMap;

        if ($tx === null || (int) ($tx['exp'] ?? 0) < $now) {
            $this->fatalError('invalid_request', '授权请求已过期或无效，请重新发起授权。');
            return;
        }

        $clientId = (string) ($tx['client_id'] ?? '');
        $redirectUri = (string) ($tx['redirect_uri'] ?? '');
        $state = (string) ($tx['state'] ?? '');
        $responseType = (string) ($tx['response_type'] ?? 'code');
        $types = is_array($tx['types'] ?? null) ? array_values(array_filter($tx['types'], 'is_string')) : [];
        $txScopes = is_array($tx['scopes'] ?? null) ? array_values(array_filter($tx['scopes'], 'is_string')) : [];
        $codeChallenge = (string) ($tx['code_challenge'] ?? '');
        $codeChallengeMethod = (string) ($tx['code_challenge_method'] ?? '');
        $nonce = (string) ($tx['nonce'] ?? '');
        $responseMode = (string) ($tx['response_mode'] ?? '');
        $requestedMailbox = $this->request->str('mail_address');
        $action = $this->request->str('action');

        $client = ClientRepository::find($clientId);
        if ($client === null || !ClientRepository::redirectUriAllowed($client, $redirectUri)) {
            $this->fatalError('invalid_request', '客户端或回调地址无效。');
            return;
        }
        // Revalidate client approval & policy against current DB state.
        if (!ClientRepository::isApproved($client)) {
            $this->fatalError('unauthorized_client', '该客户端尚未通过审核。');
            return;
        }

        $user = SessionManager::user();
        if ($user === null) {
            $this->errorRedirect($redirectUri, 'login_required', 'Your session expired. Please sign in again.', $state, $responseMode, $types);
            return;
        }
        $userId = (int) $user['id'];
        if ($userId !== (int) ($tx['user_id'] ?? 0)) {
            $this->fatalError('invalid_request', '登录账号已变更，请重新发起授权。');
            return;
        }

        if ($action !== 'allow') {
            Logger::audit('authorize_denied', (string) $userId, $clientId, $this->request->ip());
            $this->errorRedirect($redirectUri, 'access_denied', 'The user denied the request.', $state, $responseMode, $types);
            return;
        }

        $profile = ClientRepository::profileFor($client, $this->profile);
        $typeError = $this->validateResponseType($types, $profile);
        if ($typeError !== null || !ClientRepository::allowsResponseType($client, $types)) {
            $this->errorRedirect($redirectUri, 'unauthorized_client', $typeError ?? 'This client may not use response_type=' . $responseType . '.', $state, $responseMode, $types);
            return;
        }
        if (in_array('code', $types, true)) {
            $pkceError = $this->validatePkce($client, $profile, $codeChallenge, $codeChallengeMethod);
            if ($pkceError !== null) {
                $this->errorRedirect($redirectUri, 'invalid_request', $pkceError, $state, $responseMode, $types);
                return;
            }
        }

        $scopes = Scope::normalize($txScopes, ClientRepository::allowedScopes($client));
        if ($scopes === [] || !Scope::same($scopes, $txScopes)) {
            $this->errorRedirect($redirectUri, 'invalid_scope', 'The requested scopes are no longer permitted for this client.', $state, $responseMode, $types);
            return;
        }

        $missing = ProfileCompleteness::missing($user, $scopes);
        if ($missing !== []) {
            $this->requireProfile($client, $missing, [
                'client_id' => $clientId,
                'redirect_uri' => $redirectUri,
                'response_type' => $responseType,
                'scope' => Scope::join($scopes),
                'state' => $state,
                'code_challenge' => $codeChallenge,
                'code_challenge_method' => $codeChallengeMethod,
                'nonce' => $nonce,
                'response_mode' => $responseMode,
            ]);
            return;
        }

        $mailAddress = $this->resolveMailAddress($userId, $scopes, $requestedMailbox);
        if (Scope::has($scopes, 'mail') && $mailAddress === null) {
            Logger::audit('authorize_no_mailbox', (string) $userId, $clientId, $this->request->ip());
            $this->errorRedirect($redirectUri, 'access_denied', 'No mailbox has been assigned to this account.', $state, $responseMode, $types);
            return;
        }

        ConsentRepository::record($userId, $clientId, $scopes);
        Logger::audit('authorize_granted', (string) $userId, $clientId, $this->request->ip(), [
            'scope' => $scopes,
            'response_type' => $responseType,
        ]);

        $this->complete(
            $client,
            $userId,
            $scopes,
            $types,
            $redirectUri,
            $state,
            $responseType,
            $codeChallenge,
            $codeChallengeMethod,
            $nonce,
            $responseMode,
            $mailAddress,
            $profile
        );
    }

    /**
     * Issue whatever the response_type asked for and redirect back.
     *
     * @param array<string, mixed> $client
     * @param list<string> $scopes
     * @param list<string> $types
     */
    private function complete(
        array $client,
        int $userId,
        array $scopes,
        array $types,
        string $redirectUri,
        string $state,
        string $responseType,
        string $codeChallenge,
        string $codeChallengeMethod,
        string $nonce,
        string $responseMode,
        ?string $mailAddress,
        ?string $profile = null
    ): void {
        $wantsCode = in_array('code', $types, true);
        $wantsToken = in_array('token', $types, true);
        $wantsIdToken = in_array('id_token', $types, true);
        $isImplicitOrHybrid = $wantsToken || $wantsIdToken;

        $params = [];
        $issuedCode = null;

        if ($wantsCode) {
            $normalizedMethod = $codeChallenge === '' ? '' : 'S256';
            $issuedCode = $this->issueCode(
                (string) $client['client_id'],
                $userId,
                $scopes,
                $redirectUri,
                $codeChallenge,
                $normalizedMethod,
                $nonce,
                $mailAddress
            );
            $params['code'] = $issuedCode;
        }

        $tokenService = new TokenService($this->request, $profile ?? ClientRepository::profileFor($client));

        if ($wantsToken) {
            // Implicit / hybrid with access_token (no refresh token: RFC 6749 §4.2.2).
            // Only include id_token when `id_token` was actually requested in response_type.
            $issued = $tokenService->issue(
                $client,
                $userId,
                $scopes,
                $nonce === '' ? null : $nonce,
                null,
                false,
                $mailAddress,
                $issuedCode,
                $wantsIdToken
            );
            $params['access_token'] = (string) $issued['access_token'];
            $params['token_type'] = (string) $issued['token_type'];
            $params['expires_in'] = (string) $issued['expires_in'];
            $params['scope'] = (string) $issued['scope'];
            if ($wantsIdToken && isset($issued['id_token'])) {
                $params['id_token'] = (string) $issued['id_token'];
            }
        } elseif ($wantsIdToken) {
            // response_type=id_token or response_type=code id_token:
            // issue ONLY id_token (no access_token).
            $params['id_token'] = $tokenService->issueIdToken(
                $client,
                $userId,
                $scopes,
                $nonce === '' ? null : $nonce,
                SessionManager::currentSessionId(),
                $mailAddress,
                $issuedCode
            );
        }

        if ($state !== '') {
            $params['state'] = $state;
        }

        $effectiveMode = $responseMode !== '' ? $responseMode : ($isImplicitOrHybrid ? 'fragment' : 'query');

        Logger::audit('authorize_grant_issued', (string) $userId, (string) $client['client_id'], $this->request->ip(), [
            'response_type' => $responseType,
            'delivery' => $effectiveMode,
        ]);

        $this->redirectWith($redirectUri, $params, $effectiveMode);
    }

    /**
     * Validate PKCE parameters for a flow that issues an authorization code.
     *
     * @param array<string, mixed> $client
     */
    private function validatePkce(array $client, string $profile, string $codeChallenge, string $codeChallengeMethod): ?string
    {
        $hasChallenge = $codeChallenge !== '';
        $confidential = ClientRepository::isConfidential($client);
        $clientPolicy = ClientRepository::requiresPkce($client);

        // Public clients have no secret, so PKCE is unconditionally required
        // regardless of OAUTH21_REQUIRE_PKCE or OAUTH2_REQUIRE_PKCE.
        if (!$confidential) {
            $pkceRequired = true;
        } elseif ($profile === ClientRepository::OAUTH21) {
            $pkceRequired = Config::bool('OAUTH21_REQUIRE_PKCE', true);
        } elseif ($clientPolicy !== null) {
            $pkceRequired = $clientPolicy;
        } else {
            $pkceRequired = Config::bool('OAUTH2_REQUIRE_PKCE', true);
        }

        if ($pkceRequired && !$hasChallenge) {
            return 'code_challenge is required (PKCE).';
        }
        if ($hasChallenge) {
            if (strtoupper(trim($codeChallengeMethod)) !== 'S256') {
                return 'code_challenge_method=S256 is required.';
            }
        }
        return null;
    }

    /** @return list<string> */
    private function parseResponseType(string $value): array
    {
        $value = trim($value);
        if ($value === '') {
            return [];
        }
        $parts = preg_split('/\s+/', $value) ?: [];
        return array_values(array_unique(array_filter($parts, static fn (string $p): bool => $p !== '')));
    }

    /** @param list<string> $types */
    private function validateResponseType(array $types, string $profile): ?string
    {
        if ($types === []) {
            return 'response_type is required.';
        }
        if (!ClientRepository::isKnownResponseType($types)) {
            return 'Unsupported response_type: ' . implode(' ', $types) . '.';
        }

        // OAuth 2.1 removed the implicit and hybrid flows.
        if ($profile === ClientRepository::OAUTH21 && ClientRepository::normalizeResponseType($types) !== 'code') {
            return 'This client is set to OAuth 2.1, which only allows response_type=code.';
        }

        return null;
    }

    /**
     * Resolve which mailbox a `mail` scope grant is for.
     *
     * `$requested` is what the consent form submitted — the user always picks the
     * address there. It is validated against the account's mailboxes, so a
     * foreign address can never be bound to a token. Mailboxes have no primary,
     * so the fallback is simply the first one.
     *
     * @param list<string> $scopes
     */
    private function resolveMailAddress(int $userId, array $scopes, string $requested): ?string
    {
        if (!Scope::has($scopes, 'mail')) {
            return null;
        }
        $addresses = array_map(
            static fn (array $m): string => (string) $m['address'],
            MailboxRepository::forUser($userId)
        );
        if ($addresses === []) {
            return null;
        }
        if ($requested !== '' && in_array($requested, $addresses, true)) {
            return $requested;
        }
        return MailboxRepository::firstAddress($userId) ?? $addresses[0];
    }

    /**
     * Legacy /oauth/poll_login — used by custom pages that display a login code
     * and then exchange the verified code for an authorization code.
     */
    public function pollLogin(): void
    {
        $loginCode = trim((string) $this->request->str('login_code'));
        $pollSecret = trim((string) $this->request->str('poll_secret'));
        $clientId = (string) $this->request->str('client_id');
        $redirectUri = (string) $this->request->str('redirect_uri');
        $state = (string) $this->request->str('state');
        $scopeRaw = (string) $this->request->str('scope');
        $challenge = (string) $this->request->str('code_challenge');
        $challengeMethod = strtoupper((string) $this->request->str('code_challenge_method'));

        if ($loginCode === '' || $clientId === '' || $redirectUri === '') {
            Response::oauthError('invalid_request', 'login_code, client_id and redirect_uri are required.');
            return;
        }
        if (!Logger::rateLimit('poll_login:' . $this->request->ip(), 120, 60)) {
            Response::oauthError('rate_limit_exceeded', 'Too many requests.', 429);
            return;
        }

        $client = ClientRepository::find($clientId);
        if ($client === null || !ClientRepository::isApproved($client)) {
            Response::oauthError('invalid_client', 'Unknown or unapproved client.');
            return;
        }
        if (!ClientRepository::redirectUriAllowed($client, $redirectUri)) {
            Response::oauthError('invalid_request', 'Invalid redirect_uri.');
            return;
        }

        $profile = ClientRepository::profileFor($client, $this->profile);
        $pkceError = $this->validatePkce($client, $profile, $challenge, $challengeMethod);
        if ($pkceError !== null) {
            Response::oauthError('invalid_request', $pkceError);
            return;
        }

        $row = LoginRequestRepository::findByCode($loginCode);
        if ($row === null) {
            Response::oauthError('invalid_request', 'Unknown login_code.');
            return;
        }

        // This endpoint hands out an authorization code for the account behind
        // the login code, so the caller must prove it created the code.
        if (!LoginRequestRepository::pollSecretMatches($row, $pollSecret)) {
            Response::oauthError('invalid_request', 'Invalid poll_secret.', 403);
            return;
        }
        if ((string) $row['client_id'] !== '' && (string) $row['client_id'] !== $clientId) {
            Response::oauthError('invalid_request', 'This login code belongs to another client.');
            return;
        }

        if (LoginRequestRepository::effectiveStatus($row) !== 'verified') {
            Response::noContent();
            return;
        }

        $qqId = (int) $row['qq_id'];
        if ($qqId <= 0) {
            Response::oauthError('server_error', 'no_subject', 500);
            return;
        }

        $user = UserRepository::findOrCreateByQq($qqId);
        if (!UserRepository::isActive($user)) {
            Logger::audit('poll_login_disabled_account', (string) $user['id'], $clientId, $this->request->ip());
            Response::oauthError('access_denied', 'This account is disabled.', 403);
            return;
        }

        // Nothing on this path is shown to the user — the integration drives it —
        // so it may only use scopes the user already confirmed on the consent
        // screen. Asking for more has to go through /oauth/authorize, where the
        // user sees what the application wants to read. (`openid` alone never
        // needs a consent, exactly like on the authorization endpoint.)
        $userId = (int) $user['id'];
        $scopes = Scope::normalize(Scope::parse($scopeRaw), ClientRepository::allowedScopes($client));
        if ($scopes === []) {
            Response::oauthError('invalid_scope', 'No requested scope is permitted for this client.');
            return;
        }
        if (!ConsentRepository::covers($scopes, ConsentRepository::grantedScopes($userId, $clientId))) {
            Logger::audit('poll_login_consent_required', (string) $userId, $clientId, $this->request->ip(), ['scope' => $scopes]);
            Response::oauthError(
                'consent_required',
                'The user has not confirmed these scopes; send the browser to /oauth/authorize first.',
                403
            );
            return;
        }

        // One-shot: only one authorization code may be derived from a login code.
        // Checked last, so a request that is refused above leaves the code usable.
        if (!LoginRequestRepository::claimVerified($row)) {
            Response::noContent();
            return;
        }
        ConsentRepository::touch($userId, $clientId);

        $method = $challenge === '' ? '' : 'S256';
        $code = $this->issueCode(
            $clientId,
            $userId,
            $scopes,
            $redirectUri,
            $challenge,
            $method,
            '',
            $this->resolveMailAddress($userId, $scopes, '')
        );

        $params = ['code' => $code];
        if ($state !== '') {
            $params['state'] = $state;
        }
        Response::json(['redirect' => $this->appendQuery($redirectUri, $params)]);
    }

    /** @param list<string> $scopes */
    private function issueCode(
        string $clientId,
        int $userId,
        array $scopes,
        string $redirectUri,
        string $codeChallenge,
        string $codeChallengeMethod,
        string $nonce,
        ?string $mailAddress = null
    ): string {
        $code = Crypto::token(24);
        Database::insert('oauth_codes', [
            'code_hash' => Crypto::hash($code),
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => $redirectUri,
            'code_challenge' => $codeChallenge === '' ? null : $codeChallenge,
            'code_challenge_method' => $codeChallengeMethod === '' ? null : $codeChallengeMethod,
            'scope' => json_encode($scopes),
            'nonce' => $nonce === '' ? null : $nonce,
            'mail_address' => $mailAddress,
            'session_id' => SessionManager::currentSessionId(),
            'created_at' => Clock::now(),
            'expires_at' => Clock::at(time() + Config::int('AUTH_CODE_TTL', 60)),
            'used' => 0,
        ]);
        return $code;
    }

    /**
     * Send the user to the account page in "complete your profile" mode,
     * preserving the original authorize request so the flow resumes where it
     * left off.
     *
     * @param array<string, mixed> $client
     * @param list<string> $missing
     * @param array<string, string> $authorizeParams
     */
    private function requireProfile(array $client, array $missing, array $authorizeParams): void
    {
        Logger::audit('authorize_profile_incomplete', null, (string) $client['client_id'], $this->request->ip(), [
            'missing' => array_values($missing),
        ]);
        // /account/complete is kept as a stable URL for the flow; it forwards
        // here, and the user center renders the task inline.
        Response::redirect('/account/complete?' . http_build_query([
            'fields' => implode(',', $missing),
            'return' => '/oauth/authorize?' . http_build_query($authorizeParams),
            'client' => (string) ($client['name'] ?? $client['client_id']),
        ]));
    }

    /** @return array<string, string> */
    private function authorizeParamsFromRequest(): array
    {
        $keys = [
            'client_id', 'redirect_uri', 'response_type', 'scope', 'state',
            'code_challenge', 'code_challenge_method', 'nonce', 'prompt',
            'response_mode', 'max_age',
        ];
        $params = [];
        foreach ($keys as $key) {
            $value = $this->request->str($key);
            if ($value !== '') {
                $params[$key] = $value;
            }
        }
        return $params;
    }

    /**
     * @param array<string, mixed> $client
     * @param array<string, mixed> $user
     * @param list<string> $scopes
     * @param list<string> $types
     * @param list<array<string, mixed>> $mailboxes
     */
    private function renderConsent(
        array $client,
        array $user,
        array $scopes,
        array $types,
        string $redirectUri,
        string $state,
        string $responseType,
        string $codeChallenge,
        string $codeChallengeMethod,
        string $nonce,
        string $responseMode,
        string $profile,
        array $mailboxes
    ): void {
        SessionManager::start();
        $now = time();
        if (!isset($_SESSION['oauth_consent_tx']) || !is_array($_SESSION['oauth_consent_tx'])) {
            $_SESSION['oauth_consent_tx'] = [];
        }
        foreach ($_SESSION['oauth_consent_tx'] as $k => $entry) {
            if (!is_array($entry) || (int) ($entry['exp'] ?? 0) < $now) {
                unset($_SESSION['oauth_consent_tx'][$k]);
            }
        }
        if (count($_SESSION['oauth_consent_tx']) >= 20) {
            $_SESSION['oauth_consent_tx'] = array_slice($_SESSION['oauth_consent_tx'], -19, null, true);
        }

        $txId = Crypto::token(24);
        $_SESSION['oauth_consent_tx'][$txId] = [
            'user_id' => (int) $user['id'],
            'client_id' => (string) $client['client_id'],
            'redirect_uri' => $redirectUri,
            'response_type' => $responseType,
            'types' => $types,
            'scopes' => $scopes,
            'state' => $state,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => $codeChallengeMethod,
            'nonce' => $nonce,
            'response_mode' => $responseMode,
            'profile' => $profile,
            'exp' => $now + 900,
        ];

        $nickname = UserRepository::profile((int) $user['id'])['nickname'] ?? null;
        View::render('consent/show', [
            'pageTitle' => '授权 ' . ($client['name'] ?? $client['client_id']),
            'client' => $client,
            'user' => $user,
            'displayName' => is_string($nickname) && trim($nickname) !== '' ? $nickname : (string) $user['username'],
            'scopes' => $scopes,
            'mailboxes' => $mailboxes,
            'consentTx' => $txId,
            'params' => [
                'consent_tx' => $txId,
            ],
            'centered' => true,
            'pageScript' => 'consent.js',
        ], 'app');
        Logger::audit('consent_shown', (string) $user['id'], (string) $client['client_id'], $this->request->ip(), ['scope' => $scopes]);
    }

    /**
     * Deliver authorization response parameters via query, fragment, or form_post.
     *
     * @param array<string, string> $params
     */
    private function redirectWith(string $redirectUri, array $params, string $effectiveMode): void
    {
        if ($effectiveMode === 'form_post') {
            $this->renderFormPost($redirectUri, $params);
            return;
        }

        if ($effectiveMode === 'fragment') {
            $url = $redirectUri;
            if ($params !== []) {
                $url .= (str_contains($url, '#') ? '&' : '#') . http_build_query($params);
            }
            Response::redirect($url);
            return;
        }

        $url = $params === [] ? $redirectUri : $this->appendQuery($redirectUri, $params);
        Response::redirect($url);
    }

    /** @param array<string, string> $params */
    private function renderFormPost(string $redirectUri, array $params): void
    {
        http_response_code(200);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        $action = htmlspecialchars($redirectUri, ENT_QUOTES, 'UTF-8');
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Redirecting…</title></head>'
            . '<body onload="document.forms[0].submit()">'
            . '<form method="post" action="' . $action . '">';
        foreach ($params as $name => $value) {
            echo '<input type="hidden" name="' . htmlspecialchars($name, ENT_QUOTES, 'UTF-8')
                . '" value="' . htmlspecialchars($value, ENT_QUOTES, 'UTF-8') . '">';
        }
        echo '<noscript><button type="submit">Continue</button></noscript>'
            . '</form></body></html>';
    }

    /** @param list<string> $types */
    private function errorRedirect(
        string $redirectUri,
        string $error,
        string $description,
        ?string $state,
        string $responseMode = '',
        array $types = []
    ): void {
        $params = ['error' => $error, 'error_description' => $description];
        if (is_string($state) && $state !== '') {
            $params['state'] = $state;
        }
        $isImplicitOrHybrid = in_array('token', $types, true) || in_array('id_token', $types, true);
        $effectiveMode = in_array($responseMode, ['query', 'fragment', 'form_post'], true)
            ? $responseMode
            : ($isImplicitOrHybrid ? 'fragment' : 'query');
        $this->redirectWith($redirectUri, $params, $effectiveMode);
    }

    /** @param array<string, string> $params */
    private function appendQuery(string $url, array $params): string
    {
        $separator = str_contains($url, '?') ? '&' : '?';
        return $url . $separator . http_build_query($params);
    }

    /**
     * The authorize endpoint owns exactly one browser page. A request that
     * cannot be served has nothing to consent to, so the consent template
     * renders its error state instead of a separate page.
     */
    private function fatalError(string $error, string $description): void
    {
        View::render('consent/show', [
            'pageTitle' => '授权错误',
            'error' => $error,
            'errorDescription' => $description,
            'centered' => true,
            'pageScript' => 'consent.js',
        ], 'app');
        if (!headers_sent()) {
            http_response_code(400);
        }
    }
}
