<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Csrf;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\Roles;

/**
 * Application console: any normal `user` account may submit and manage its own
 * OAuth clients. Every submission is reviewed by an administrator before the
 * client becomes usable. Administrators cannot own applications.
 */
final class DeveloperController
{
    public function __construct(private readonly Request $request)
    {
    }

    /** The self-service app console is for ordinary users, never administrators. */
    private static function canDevelop(array $user): bool
    {
        return Roles::canDevelop($user['role'] ?? null);
    }

    private function requireDeveloper(): array
    {
        $user = SessionManager::user();
        if ($user === null) {
            Response::json(['error' => 'login_required'], 401);
            exit;
        }
        if (!self::canDevelop($user)) {
            Response::json(['error' => 'user_account_required'], 403);
            exit;
        }
        return $user;
    }

    /** GET /account/api/apps — the developer's own applications. */
    public function apps(): void
    {
        $user = $this->requireDeveloper();

        $items = [];
        foreach (ClientRepository::byOwner((int) $user['id']) as $client) {
            $items[] = $this->present($client);
        }

        Response::json([
            'items' => $items,
            'can_develop' => true,
            // What a user may ask for, and what the form pre-ticks. All three
            // lists come from the same constants the admin console uses, so a
            // request cannot ask for something the reviewer cannot grant.
            'assignable_scopes' => Scope::SUPPORTED,
            'assignable_grant_types' => ClientRepository::GRANT_TYPES,
            'assignable_response_types' => ClientRepository::RESPONSE_TYPES,
            'default_grant_types' => ClientRepository::DEFAULT_GRANT_TYPES,
            'default_response_types' => ClientRepository::DEFAULT_RESPONSE_TYPES,
        ]);
    }

    /** POST /account/api/apps/create */
    public function create(): void
    {
        $user = $this->requireDeveloper();
        Csrf::requireValid($this->request->str('_csrf'));

        if (!Logger::rateLimit('dev_app_create:' . $user['id'], 5, 3600)) {
            Response::json(['error' => 'rate_limit_exceeded'], 429);
            return;
        }

        $input = $this->validated();
        if ($input === null) {
            return;
        }

        $clientId = 'c_' . Crypto::randomHex(8);
        $id = ClientRepository::create([
            'client_id' => $clientId,
            'name' => $input['name'],
            'type' => $input['type'],
            'redirect_uris' => json_encode($input['redirect_uris']),
            'scope_allowed' => json_encode($input['scopes']),
            'grant_types' => json_encode($input['grant_types']),
            'response_types' => json_encode($input['response_types']),
            'logout_callback_url' => $input['logout_callback_url'] === '' ? null : $input['logout_callback_url'],
            'owner_id' => (int) $user['id'],
            'verified' => 0,
            'approved' => 0,
            'review_status' => 'pending',
        ]);

        $secret = null;
        if ($input['type'] === 'confidential') {
            $secret = Crypto::token(32);
            ClientRepository::storeSecret($id, $secret);
        }

        Logger::audit('client_submitted', (string) $user['id'], $clientId, $this->request->ip(), ['name' => $input['name']]);
        Response::json([
            'ok' => true,
            'id' => $id,
            'client_id' => $clientId,
            'client_secret' => $secret,
            'review_status' => 'pending',
        ]);
    }

    /** POST /account/api/apps/update */
    public function update(): void
    {
        $user = $this->requireDeveloper();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $client = ClientRepository::findOwnedBy($id, (int) $user['id']);
        if ($client === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }

        $input = $this->validated();
        if ($input === null) {
            return;
        }

        // Changing anything that affects client authentication, where a user is
        // redirected, what data is requested, or which flows may be used requires
        // a fresh review.
        $scopeChanged = !Scope::same(ClientRepository::allowedScopes($client), $input['scopes']);
        $needsReview = (string) ($client['type'] ?? 'confidential') !== $input['type']
            || ClientRepository::redirectUris($client) !== $input['redirect_uris']
            || (string) ($client['logout_callback_url'] ?? '') !== $input['logout_callback_url']
            || $scopeChanged
            || ClientRepository::grantTypes($client) !== $input['grant_types']
            || ClientRepository::responseTypes($client) !== $input['response_types'];

        $fields = [
            'name' => $input['name'],
            'type' => $input['type'],
            'redirect_uris' => json_encode($input['redirect_uris']),
            'scope_allowed' => json_encode($input['scopes']),
            'grant_types' => json_encode($input['grant_types']),
            'response_types' => json_encode($input['response_types']),
            'logout_callback_url' => $input['logout_callback_url'] === '' ? null : $input['logout_callback_url'],
        ];

        if ($needsReview) {
            $fields['review_status'] = 'pending';
            $fields['review_note'] = null;
            $fields['reviewed_by'] = null;
            $fields['reviewed_at'] = null;
            $fields['approved'] = 0;
            $fields['verified'] = 0;
        } else {
            $fields['review_status'] = ClientRepository::reviewStatus($client);
        }

        $secret = null;
        if ($input['type'] === 'public') {
            $fields['client_secret_hash'] = null;
            $fields['client_secret_enc'] = null;
        } elseif (empty($client['client_secret_hash'])) {
            $secret = Crypto::token(32);
        }

        Database::transaction(static function () use ($id, $fields, $secret, $scopeChanged, $client, $input): void {
            Database::update('clients', $fields, ['id' => $id]);
            if ($secret !== null) {
                ClientRepository::storeSecret($id, $secret);
            }
            // A different scope set withdraws the consents users already gave (and
            // any token asking for a scope the application may no longer use).
            if ($scopeChanged) {
                ConsentRepository::invalidateForScopeChange((string) $client['client_id'], $input['scopes']);
            }
        });
        Logger::audit('client_updated', (string) $user['id'], (string) $client['client_id'], $this->request->ip(), [
            'review_required' => $needsReview,
        ]);

        Response::json([
            'ok' => true,
            'review_status' => (string) $fields['review_status'],
            'client_secret' => $secret,
        ]);
    }

    /** POST /account/api/apps/reset-secret */
    public function resetSecret(): void
    {
        $user = $this->requireDeveloper();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $client = ClientRepository::findOwnedBy($id, (int) $user['id']);
        if ($client === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }
        if (($client['type'] ?? 'public') !== 'confidential') {
            Response::json(['error' => 'not_confidential'], 422);
            return;
        }

        $secret = Crypto::token(32);
        ClientRepository::storeSecret($id, $secret);
        Logger::audit('client_secret_reset', (string) $user['id'], (string) $client['client_id'], $this->request->ip());
        Response::json(['ok' => true, 'client_secret' => $secret]);
    }

    /** POST /account/api/apps/delete */
    public function delete(): void
    {
        $user = $this->requireDeveloper();
        Csrf::requireValid($this->request->str('_csrf'));

        $id = (int) $this->request->str('id');
        $client = ClientRepository::findOwnedBy($id, (int) $user['id']);
        if ($client === null) {
            Response::json(['error' => 'not_found'], 404);
            return;
        }

        $clientId = (string) $client['client_id'];
        ClientRepository::delete($clientId);

        Logger::audit('client_deleted_by_owner', (string) $user['id'], $clientId, $this->request->ip());
        Response::json(['ok' => true]);
    }

    /** @return array<string, mixed> */
    private function present(array $client): array
    {
        return [
            'id' => (int) $client['id'],
            'client_id' => (string) $client['client_id'],
            'name' => (string) $client['name'],
            'type' => (string) $client['type'],
            'redirect_uris' => ClientRepository::redirectUris($client),
            'logout_callback_url' => (string) ($client['logout_callback_url'] ?? ''),
            'scopes' => ClientRepository::allowedScopes($client),
            'grant_types' => ClientRepository::grantTypes($client),
            'response_types' => ClientRepository::responseTypes($client),
            'require_pkce' => ClientRepository::requiresPkce($client),
            'review_status' => ClientRepository::reviewStatus($client),
            'review_note' => (string) ($client['review_note'] ?? ''),
            'approved' => ClientRepository::isApproved($client),
            'has_secret' => !empty($client['client_secret_hash']),
            'created_at' => (string) $client['created_at'],
        ];
    }

    /**
     * Validate the submission payload.
     *
     * @return array<string, mixed>|null null when an error response was emitted
     */
    private function validated(): ?array
    {
        $result = ClientRepository::validatePayload([
            'name' => $this->request->str('name'),
            'type' => $this->request->str('type', 'public'),
            'logout_callback_url' => $this->request->str('logout_callback_url'),
            'redirect_uris' => $this->request->list('redirect_uris'),
            'scopes' => $this->request->list('scopes'),
            'grant_types' => $this->request->list('grant_types'),
            'response_types' => $this->request->list('response_types'),
        ], [
            'strictName' => true,
            'maxRedirectUris' => 10,
            'strictScopes' => true,
            'defaultScopes' => ['openid', 'profile', 'email'],
            'allowCustomGrants' => true,
            'allowCustomResponses' => true,
        ]);

        if (!$result['ok']) {
            $error = ['error' => $result['error']];
            if (isset($result['value'])) {
                $error['value'] = $result['value'];
            }
            Response::json($error, 422);
            return null;
        }

        return $result['data'];
    }
}
