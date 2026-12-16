<?php
declare(strict_types=1);

namespace Mcsog\Idp\OAuth;

use Mcsog\Idp\Domain\ClientRepository;
use Mcsog\Idp\Domain\ConsentRepository;
use Mcsog\Idp\Domain\MailboxRepository;
use Mcsog\Idp\Domain\ProfileCompleteness;
use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Domain\UserRepository;
use Mcsog\Idp\Http\Request;
use Mcsog\Idp\Http\Response;
use Mcsog\Idp\Support\Clock;
use Mcsog\Idp\Support\Crypto;
use Mcsog\Idp\Support\Csrf;
use Mcsog\Idp\Support\Database;
use Mcsog\Idp\Support\Logger;
use Mcsog\Idp\Support\View;

/**
 * OAuth 2.0 Device Authorization Grant (RFC 8628).
 */
final class DeviceFlow
{
    private const TTL = 900;
    private const INTERVAL = 10;

    /** The grant name this flow implements (RFC 8628 §3.4). */
    private const GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

    public function __construct(private readonly Request $request)
    {
    }

    public function authorize(): void
    {
        // Unauthenticated and row-creating, so it needs the same kind of limiter
        // as every other anonymous endpoint.
        if (!Logger::rateLimit('device_authorize:ip:' . $this->request->ip(), 30, 60)) {
            Response::oauthError('temporarily_unavailable', 'Too many device authorization requests.', 429);
            return;
        }

        $clientId = $this->request->str('client_id');
        $client = ClientRepository::find($clientId);
        if ($client === null || !ClientRepository::isApproved($client)) {
            Response::oauthError('invalid_client', 'Unknown or unapproved client.');
            return;
        }
        // Refuse a client that may not use the device grant *now*: otherwise the
        // user would approve a device and only then learn it cannot work.
        if (!ClientRepository::allowsGrant($client, self::GRANT)) {
            Response::oauthError('unauthorized_client', 'This client may not use the device_code grant.');
            return;
        }

        $scopes = Scope::normalize(Scope::parse($this->request->str('scope')), ClientRepository::allowedScopes($client));
        if ($scopes === []) {
            Response::oauthError('invalid_scope', 'No requested scope is permitted for this client.');
            return;
        }
        $deviceCode = Crypto::token(32);
        $userCode = self::formatUserCode(Crypto::code(8));

        Database::insert('device_flow', [
            'device_code_hash' => Crypto::hash($deviceCode),
            'user_code_hash' => Crypto::hash($userCode),
            'client_id' => $clientId,
            'scope' => json_encode($scopes),
            'expires_at' => Clock::at(time() + self::TTL),
            'interval_seconds' => self::INTERVAL,
            'status' => 'pending',
            'last_polled_at' => null,
            'user_id' => null,
        ]);

        Logger::audit('device_authorize_started', null, $clientId, $this->request->ip());

        Response::json([
            'device_code' => $deviceCode,
            'user_code' => $userCode,
            'verification_uri' => base_url('device'),
            'verification_uri_complete' => base_url('device?user_code=' . rawurlencode($userCode)),
            'interval' => self::INTERVAL,
            'expires_in' => self::TTL,
        ]);
    }

    /** Browser-facing activation page: /device (two-step informed consent). */
    public function activate(): void
    {
        SessionManager::start();
        $userCode = $this->request->str('user_code');
        $normalizedCode = self::formatUserCode($userCode);
        $submitted = $this->request->str('submit') !== '' || $this->request->method() === 'POST';

        if (!$submitted) {
            if ($normalizedCode === '') {
                $this->renderDevice(null, $userCode, null);
                return;
            }
            // Rate-limit GET lookups as well before resolving the code so
            // short user codes cannot be enumerated via GET.
            if (!Logger::rateLimit('device_activate:' . $this->request->ip(), 20, 60)) {
                $this->renderDevice(null, $userCode, '尝试过于频繁，请稍后再试。');
                return;
            }
            $row = self::findPending($normalizedCode);
            if ($row === null) {
                unset($_SESSION['device_pending_code']);
                $this->renderDevice(null, $userCode, '该设备码无效或已过期。');
                return;
            }
            $_SESSION['device_pending_code'] = $normalizedCode;
            $this->renderDevice($row, $normalizedCode, null, false, '', true);
            return;
        }

        if (!Csrf::verify($this->request->str('_csrf'))) {
            $this->renderDevice(null, $userCode, '登录状态已过期，请重试。');
            return;
        }

        // The user code is short and guessable in principle, so guessing one must
        // not be free: a wrong code here would bind somebody else's device.
        if (!Logger::rateLimit('device_activate:' . $this->request->ip(), 20, 60)) {
            $this->renderDevice(null, $userCode, '尝试过于频繁，请稍后再试。');
            return;
        }

        $user = SessionManager::user();
        if ($user === null) {
            Response::redirect('/login?return=' . rawurlencode('/device?user_code=' . rawurlencode($normalizedCode !== '' ? $normalizedCode : $userCode)));
            return;
        }

        $row = self::findPending($normalizedCode);
        if ($row === null) {
            unset($_SESSION['device_pending_code']);
            $this->renderDevice(null, $userCode, '该设备码无效或已过期。');
            return;
        }

        $client = ClientRepository::find((string) $row['client_id']);
        if ($client === null || !ClientRepository::isApproved($client)) {
            unset($_SESSION['device_pending_code']);
            $this->renderDevice(null, $userCode, '该客户端尚未通过审核或已不可用。');
            return;
        }
        $clientName = (string) ($client['name'] ?? $row['client_id']);

        $pendingCode = is_string($_SESSION['device_pending_code'] ?? null) ? $_SESSION['device_pending_code'] : '';
        $matchesPending = $pendingCode !== '' && hash_equals($pendingCode, $normalizedCode);
        $action = strtolower(trim($this->request->str('action')));
        $confirm = $this->request->str('confirm') === '1';

        if ($action === 'deny' && $matchesPending) {
            $denied = Database::execute(
                "UPDATE device_flow SET status = 'denied' WHERE id = :id AND status = 'pending' AND expires_at > :now",
                [':id' => (int) $row['id'], ':now' => Clock::now()]
            );
            unset($_SESSION['device_pending_code']);
            if ($denied !== 1) {
                $this->renderDevice(null, $normalizedCode, '该设备码无效或已过期。');
                return;
            }
            Logger::audit('device_denied', (string) $user['id'], (string) $row['client_id'], $this->request->ip());
            $this->renderDevice(null, '', '已拒绝该设备的登录请求。');
            return;
        }

        // Step 1: if the user has not yet seen and confirmed this exact pending
        // code, display client name + scopes and require confirm=1.
        if (!$confirm || !$matchesPending) {
            $_SESSION['device_pending_code'] = $normalizedCode;
            $this->renderDevice($row, $normalizedCode, null, false, $clientName, true);
            return;
        }

        // Step 2: user explicitly confirmed the previewed device code.
        $scopes = Scope::decode($row['scope'] ?? null);
        $userId = (int) $user['id'];

        $missing = ProfileCompleteness::missing($user, $scopes);
        if ($missing !== []) {
            Logger::audit('device_profile_incomplete', (string) $userId, (string) $row['client_id'], $this->request->ip(), [
                'missing' => array_values($missing),
            ]);
            Response::redirect('/account/complete?' . http_build_query([
                'fields' => implode(',', $missing),
                'return' => '/device?user_code=' . rawurlencode($normalizedCode),
                'client' => $clientName,
            ]));
            return;
        }

        $mailAddress = null;
        if (Scope::has($scopes, 'mail')) {
            $mailboxes = MailboxRepository::forUser($userId);
            if ($mailboxes === []) {
                Logger::audit('device_no_mailbox', (string) $userId, (string) $row['client_id'], $this->request->ip());
                $this->renderDevice($row, $normalizedCode, '当前账号未分配可用邮箱，无法授权 mail 权限。', false, $clientName, true);
                return;
            }
            $requestedMailbox = $this->request->str('mail_address');
            $addresses = array_map(static fn (array $m): string => (string) $m['address'], $mailboxes);
            if ($requestedMailbox !== '' && in_array($requestedMailbox, $addresses, true)) {
                $mailAddress = $requestedMailbox;
            } else {
                $mailAddress = MailboxRepository::firstAddress($userId) ?? $addresses[0];
            }
        }

        // Atomically transition pending -> authorized BEFORE recording consent.
        if (array_key_exists('mail_address', $row)) {
            $updated = Database::execute(
                "UPDATE device_flow SET status = 'authorized', user_id = :uid, mail_address = :mail
                  WHERE id = :id AND status = 'pending' AND expires_at > :now",
                [':uid' => $userId, ':mail' => $mailAddress, ':id' => (int) $row['id'], ':now' => Clock::now()]
            );
        } else {
            $updated = Database::execute(
                "UPDATE device_flow SET status = 'authorized', user_id = :uid
                  WHERE id = :id AND status = 'pending' AND expires_at > :now",
                [':uid' => $userId, ':id' => (int) $row['id'], ':now' => Clock::now()]
            );
        }
        unset($_SESSION['device_pending_code']);

        if ($updated !== 1) {
            $this->renderDevice(null, $normalizedCode, '该设备码无效或已过期。');
            return;
        }

        ConsentRepository::record($userId, (string) $row['client_id'], $scopes);
        Logger::audit('device_authorized', (string) $userId, (string) $row['client_id'], $this->request->ip(), ['scope' => $scopes]);

        $this->renderDevice(null, $normalizedCode, null, true, $clientName);
    }

    /** The still-usable grant behind a user code, or null when there is none. */
    private static function findPending(string $userCode): ?array
    {
        $normalized = self::formatUserCode($userCode);
        if ($normalized === '') {
            return null;
        }
        $row = Database::one(
            "SELECT * FROM device_flow WHERE user_code_hash = :h AND status = 'pending' AND expires_at > :now",
            [':h' => Crypto::hash($normalized), ':now' => Clock::now()]
        );
        if ($row === null || Clock::ts((string) $row['expires_at']) <= time()) {
            return null;
        }
        return $row;
    }

    /**
     * Render the single device page in whichever of its states applies.
     *
     * @param array<string,mixed>|null $row the pending grant, when the code resolves
     */
    private function renderDevice(?array $row, string $userCode, ?string $error, bool $success = false, string $clientName = '', bool $confirm = false): void
    {
        if ($row !== null && $clientName === '') {
            $client = ClientRepository::find((string) $row['client_id']);
            $clientName = (string) ($client['name'] ?? $row['client_id']);
        }

        $scopes = $row === null ? [] : Scope::decode($row['scope'] ?? null);
        $user = SessionManager::user();
        $mailboxes = ($user !== null && Scope::has($scopes, 'mail'))
            ? MailboxRepository::forUser((int) $user['id'])
            : [];

        View::render('device/index', [
            'pageTitle' => $success ? '设备已绑定' : '绑定设备',
            'userCode' => $userCode,
            'user' => $user,
            'error' => $error,
            'success' => $success,
            'confirm' => $confirm && $row !== null,
            'clientName' => $clientName,
            'scopes' => $scopes,
            'mailboxes' => $mailboxes,
            'centered' => true,
            'pageScript' => 'device.js',
        ], 'app');
    }

    /** Called from the token endpoint with grant_type=device_code. */
    public function poll(): void
    {
        $deviceCode = $this->request->str('device_code');
        if ($deviceCode === '') {
            Response::oauthError('invalid_request', 'device_code is required.');
            return;
        }

        $client = ClientRepository::authenticate($this->request);
        if ($client === null) {
            Response::oauthError('invalid_client', 'Client authentication failed.', 401);
            return;
        }
        if (empty($client['approved']) || !ClientRepository::isApproved($client)) {
            Response::oauthError('unauthorized_client', 'This client has not been approved yet.');
            return;
        }

        $row = Database::one('SELECT * FROM device_flow WHERE device_code_hash = :h', [':h' => Crypto::hash($deviceCode)]);
        if ($row === null) {
            Response::oauthError('invalid_grant', 'Unknown device_code.');
            return;
        }
        // The device code belongs to the client that requested it (RFC 8628 §3.4).
        if (!hash_equals((string) $row['client_id'], (string) $client['client_id'])) {
            Response::oauthError('invalid_grant', 'device_code/client mismatch.');
            return;
        }

        $now = time();
        if (Clock::ts((string) $row['expires_at']) < $now || $row['status'] === 'expired') {
            Response::oauthError('expired_token', 'The device code has expired.');
            return;
        }

        // Enforce the polling interval (RFC 8628 slow_down).
        if (!empty($row['last_polled_at'])) {
            $elapsed = $now - Clock::ts((string) $row['last_polled_at']);
            $interval = max(1, (int) $row['interval_seconds']);
            if ($elapsed < $interval) {
                Database::update('device_flow', ['interval_seconds' => $interval + 5], ['id' => (int) $row['id']]);
                Response::oauthError('slow_down', 'Polling too frequently.');
                return;
            }
        }
        Database::update('device_flow', ['last_polled_at' => Clock::now()], ['id' => (int) $row['id']]);

        if ($row['status'] === 'denied') {
            Response::oauthError('access_denied', 'The user denied the request.');
            return;
        }
        if ($row['status'] !== 'authorized') {
            Response::oauthError('authorization_pending', 'The user has not approved the request yet.');
            return;
        }

        $scopes = Scope::decode($row['scope']);
        $userId = (int) $row['user_id'];
        // The approval may be minutes old: the account must still be usable.
        if (!UserRepository::isActiveId($userId)) {
            Logger::audit('token_denied_disabled_user', (string) $userId, (string) $row['client_id'], $this->request->ip(), ['grant' => 'device_code']);
            Response::oauthError('invalid_grant', 'The account is disabled.');
            return;
        }

        $mailAddress = null;
        if (Scope::has($scopes, 'mail')) {
            $mailAddress = (string) ($row['mail_address'] ?? '');
            if ($mailAddress === '') {
                $mailAddress = (string) (MailboxRepository::firstAddress($userId) ?? '');
            }
            if ($mailAddress === '') {
                Response::oauthError('access_denied', 'No mailbox has been assigned to this account.');
                return;
            }
        }

        // One-shot: burn the device code before issuing, atomically, so two
        // concurrent polls cannot both mint a token.
        $claimed = Database::execute(
            "UPDATE device_flow SET status = 'expired' WHERE id = :id AND status = 'authorized'",
            [':id' => (int) $row['id']]
        );
        if ($claimed === 0) {
            Response::oauthError('invalid_grant', 'The device code has already been used.');
            return;
        }

        Response::json((new TokenService($this->request))->buildTokenResponse($client, $userId, $scopes, null, null, null, $mailAddress));
    }

    public static function formatUserCode(string $code): string
    {
        $code = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '');
        return $code === '' ? '' : trim(chunk_split($code, 4, '-'), '-');
    }
}
