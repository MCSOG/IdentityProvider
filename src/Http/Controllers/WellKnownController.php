<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\OAuth\Jwt;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Config;

/**
 * Discovery documents.
 *
 *   GET /.well-known/openid-configuration       OIDC Discovery 1.0
 *   GET /.well-known/oauth-authorization-server RFC 8414 OAuth 2.0 metadata
 *
 * Both describe the *same* endpoints — OIDC is OAuth plus an identity layer, so
 * `/oauth/authorize`, `/oauth/token` and friends serve both and the deciding
 * factor is the `openid` scope. The RFC 8414 document simply omits the OIDC-only
 * members that a plain OAuth client does not understand.
 */
final class WellKnownController
{
    /** Client authentication methods the token endpoint accepts. */
    private const CLIENT_AUTH_METHODS = ['client_secret_basic', 'client_secret_post', 'none'];

    public function configuration(): void
    {
        Response::json($this->metadata(), 200, 'public, max-age=3600');
    }

    /** RFC 8414 — OAuth 2.0 Authorization Server Metadata. */
    public function oauthAuthorizationServer(): void
    {
        $metadata = $this->metadata();

        // Members that only exist in OIDC. A plain OAuth client must not rely
        // on them, so they are not advertised here.
        $oidcOnly = [
            'userinfo_endpoint',
            'claims_supported',
            'id_token_signing_alg_values_supported',
            'subject_types_supported',
            'end_session_endpoint',
            'backchannel_logout_supported',
            'backchannel_logout_session_supported',
            // Not an OIDC member, but an extension of ours: an OAuth 2.0 client
            // has no use for it.
            'oauth_profiles_supported',
        ];
        foreach ($oidcOnly as $key) {
            unset($metadata[$key]);
        }
        $metadata['authorization_response_iss_parameter_supported'] = false;

        Response::json($metadata, 200, 'public, max-age=3600');
    }

    public function jwks(): void
    {
        $jwks = Jwt::jwks();
        if ($jwks['keys'] === []) {
            Response::json(['error' => 'server_error', 'error_description' => 'No signing keys available.'], 500);
            return;
        }
        Response::json($jwks, 200, 'public, max-age=3600');
    }

    /**
     * Shared metadata: the endpoint members are valid for both specifications.
     *
     * @return array<string, mixed>
     */
    private function metadata(): array
    {
        $issuer = rtrim(Config::str('OIDC_ISSUER', Config::str('APP_URL')), '/');

        return [
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer . '/oauth/authorize',
            'token_endpoint' => $issuer . '/oauth/token',
            'userinfo_endpoint' => $issuer . '/oauth/userinfo',
            'jwks_uri' => $issuer . '/.well-known/jwks.json',
            'revocation_endpoint' => $issuer . '/oauth/revoke',
            'introspection_endpoint' => $issuer . '/oauth/introspect',
            'device_authorization_endpoint' => $issuer . '/oauth/device_authorize',
            'end_session_endpoint' => $issuer . '/logout',
            'scopes_supported' => Scope::supported(),
            // The single definition of what the authorization endpoint can
            // serve: ClientRepository validates against the same list.
            'response_types_supported' => ClientRepository::RESPONSE_TYPES,
            'response_modes_supported' => ['query', 'fragment'],
            'grant_types_supported' => $this->grantTypesSupported(),
            'token_endpoint_auth_methods_supported' => self::CLIENT_AUTH_METHODS,
            'revocation_endpoint_auth_methods_supported' => self::CLIENT_AUTH_METHODS,
            // Introspection discloses token metadata and identity claims, so it
            // requires a confidential client: no `none` auth method.
            'introspection_endpoint_auth_methods_supported' => [
                'client_secret_basic',
                'client_secret_post',
            ],
            'code_challenge_methods_supported' => ['S256'],
            'service_documentation' => $issuer . '/',
            'claims_supported' => [
                'sub', 'name', 'preferred_username', 'nickname', 'picture', 'profile',
                'email', 'email_verified', 'mailbox', 'qq', 'bio', 'website', 'updated_at', 'sid',
            ],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'subject_types_supported' => ['public'],
            'claims_parameter_supported' => false,
            'request_parameter_supported' => false,
            'request_uri_parameter_supported' => false,
            // Protocol profiles this deployment implements. Both use the endpoints
            // above: the version is a per-client setting (`protocol_version`),
            // chosen when the client is registered.
            'oauth_profiles_supported' => ClientRepository::PROTOCOL_VERSIONS,
            // Our logout notifier uses a custom HMAC-JSON callback rather than
            // OIDC Back-Channel Logout 1.0 JWT logout tokens.
            'backchannel_logout_supported' => false,
            'backchannel_logout_session_supported' => false,
        ];
    }

    /**
     * Grants this deployment can actually serve.
     *
     * The two OAuth 2.0 legacy grants have a server-wide kill switch, and a
     * client only gets them when an administrator grants them. Advertising a
     * grant that is switched off would send a client down a path that can only
     * end in `unsupported_grant_type`. PKCE is deliberately **not** advertised
     * as a boolean: there is no standard metadata member for it and the rule is
     * per client (`code_challenge_methods_supported` already says we support
     * S256).
     *
     * @return list<string>
     */
    private function grantTypesSupported(): array
    {
        $grants = ['authorization_code', 'refresh_token', 'implicit'];
        if (Config::bool('ALLOW_PASSWORD_GRANT', true)) {
            $grants[] = 'password';
        }
        if (Config::bool('ALLOW_CLIENT_CREDENTIALS', true)) {
            $grants[] = 'client_credentials';
        }
        $grants[] = 'urn:ietf:params:oauth:grant-type:device_code';

        return $grants;
    }
}
