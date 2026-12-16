<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\LoginRequestRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Hmac;
use Mcsog\Idp\Support\Logger;

/**
 * Headless authorization for third-party backends that render their own
 * "send this code to the QQ bot" page.
 *
 * The request body must be HMAC-SHA256 signed with the client_secret using the
 * X-Headless-* headers (see docs/CLIENTS.md).
 */
final class HeadlessController
{
    public function __construct(private readonly Request $request)
    {
    }

    public function authorize(): void
    {
        $ip = $this->request->ip();

        // The signature check below is this endpoint's only gate, so a wrong
        // secret must cost a failure in the shared client-secret bucket.
        if (ClientRepository::clientSecretLockedOut($ip)) {
            Response::oauthError('temporarily_unavailable', 'Too many failed signature attempts.', 429);
            return;
        }

        // All parameters MUST come exclusively from the HMAC-signed JSON body,
        // never from unsigned query parameters or form fields.
        $body = $this->request->json();
        $clientId = isset($body['client_id']) && is_scalar($body['client_id']) ? (string) $body['client_id'] : '';
        $client = ClientRepository::find($clientId);
        if ($client === null) {
            ClientRepository::recordClientSecretFailure($ip);
            Response::oauthError('invalid_client', 'Unknown client_id.');
            return;
        }

        $secret = ClientRepository::plaintextSecret($client);
        if ($secret === '' || !Hmac::verify($this->request, $secret, 'Headless')) {
            ClientRepository::recordClientSecretFailure($ip);
            Logger::audit('headless_invalid_signature', null, $clientId, $this->request->ip());
            Response::oauthError('invalid_signature', 'Signature verification failed.', 403);
            return;
        }

        if (!ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client is not approved.', 403);
            return;
        }

        $redirectUri = isset($body['redirect_uri']) && is_scalar($body['redirect_uri']) ? (string) $body['redirect_uri'] : '';
        if ($redirectUri !== '' && !ClientRepository::redirectUriAllowed($client, $redirectUri)) {
            Response::oauthError('invalid_request', 'redirect_uri is not registered for this client.');
            return;
        }

        $meta = $body['meta'] ?? null;
        $pollSecret = Crypto::token(32);
        $loginCode = LoginRequestRepository::create($clientId, $redirectUri, is_array($meta) ? $meta : [], $pollSecret);

        Logger::audit('headless_login_code_created', null, $clientId, $this->request->ip());
        Response::json([
            'login_code' => $loginCode,
            'poll_secret' => $pollSecret,
            'expires_in' => LoginRequestRepository::CODE_TTL,
        ]);
    }
}
