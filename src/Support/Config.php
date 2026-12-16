<?php
declare(strict_types=1);

namespace Mcsog\Idp\Support;

/**
 * Simple .env loader + typed accessor.
 */
final class Config
{
    /** @var array<string, mixed> */
    private static array $items = [];
    private static bool $loaded = false;

    /** @var array<string, mixed> */
    private const DEFAULTS = [
        'APP_DEBUG' => 'false',
        'APP_NAME' => 'MCSOG统一身份认证',
        'APP_URL' => 'https://id.mcsog.top',
        'APP_TIMEZONE' => 'UTC',
        'APP_KEY' => '',

        'DB_HOST' => '127.0.0.1',
        'DB_PORT' => '3306',
        'DB_NAME' => 'mcsog_idp',
        'DB_USER' => 'mcsog_idp',
        'DB_PASS' => '',

        'LOG_DIR' => '',

        'SESSION_NAME' => 'mcsog_idp_session',
        // Long-lived by design: the IdP session is the SSO anchor, so closing
        // the browser must not sign the user out. This is the *idle* window —
        // every request renews it — and it is clamped to SESSION_ABSOLUTE_TTL
        // below, which caps how long a session may live however active it is.
        'SESSION_TTL' => '2592000',
        // Hard ceiling on a session's total age, however active it is. 90 days;
        // 0 = no ceiling.
        'SESSION_ABSOLUTE_TTL' => '7776000',
        // Empty = decide from APP_URL / the live request.
        'SESSION_COOKIE_SECURE' => '',
        'SESSION_COOKIE_DOMAIN' => '',
        // Trust `X-Forwarded-*` headers (set only when a reverse proxy really
        // sits in front: they decide the cookie's Secure flag and the IP the
        // rate limiters and audit log use).
        'TRUST_PROXY' => 'false',
        // Comma-separated list of trusted proxy IPs or CIDRs when TRUST_PROXY
        // is enabled. Empty = only trust loopback/private REMOTE_ADDR peers.
        'TRUSTED_PROXIES' => '',

        // Profile fields every account must have before it can be used.
        // Collected lazily (e.g. during an authorization request).
        'REQUIRED_PROFILE_FIELDS' => 'nickname',

        // Linking a brand-new external identity to an existing account by
        // e-mail address alone is an account-takeover vector; off by default.
        'EXTERNAL_LOGIN_EMAIL_MATCH' => 'false',

        // Permit loopback/private callback URLs (local development only).
        'ALLOW_PRIVATE_CALLBACKS' => 'false',

        // OIDC / JWT
        'OIDC_ISSUER' => '',
        'OIDC_KEY_DIR' => '',
        'OIDC_ACTIVE_KID' => '',

        // Mail (for Postfix/Dovecot integration + notifications)
        'MAIL_HOST' => '',
        'MAIL_PORT' => '587',
        'MAIL_USER' => '',
        'MAIL_PASS' => '',
        'MAIL_FROM' => 'no-reply@mcsog.top',
        'MAIL_FROM_NAME' => 'MCSOG统一身份认证',
        'MAIL_ENCRYPTION' => 'tls',
        // With no MAIL_HOST the message body is never written to the log unless
        // this is explicitly enabled (it contains live reset tokens).
        'MAIL_LOG_BODY' => 'false',

        // Access token TTLs (seconds)
        'ACCESS_TOKEN_TTL' => '3600',
        'REFRESH_TOKEN_TTL' => '2592000',
        'AUTH_CODE_TTL' => '60',

        // How long a user's consent stays valid **without being used**. An
        // application the user has not signed in to for this long asks for
        // consent again on the next authorization. 0 = a grant never ages out.
        'CONSENT_TTL' => '7776000',

        // Require PKCE for confidential clients too.
        //
        // /oauth/* implements OAuth 2.0 (RFC 6749) and, with the `openid`
        // scope, OIDC: every response type and grant with PKCE required by
        // default. Public clients can never opt out; set this to false only if
        // a legacy confidential client genuinely cannot send a challenge.
        'OAUTH2_REQUIRE_PKCE' => 'true',

        // Clients with protocol_version = 'oauth21' implement OAuth 2.1 (RFC
        // 9700): authorization code only, PKCE always required.
        'OAUTH21_REQUIRE_PKCE' => 'true',

        // OAuth 2.0 grants that OAuth 2.1 removed.
        'ALLOW_PASSWORD_GRANT' => 'true',
        'ALLOW_CLIENT_CREDENTIALS' => 'true',

        // When true, ending an IdP session also invalidates the tokens it
        // created. Default false: signing out of the IdP leaves applications
        // signed in until their own tokens expire. Only the user center's
        // "sign out everywhere" revokes everything.
        'SESSION_BOUND_TOKENS' => 'false',

        // How often the opportunistic session janitor may run (seconds).
        'SESSION_SWEEP_INTERVAL' => '300',

        // Housekeeping of the tables that only ever grow (expired codes, login
        // requests, device grants, nonces, stale rate-limit counters). Runs
        // opportunistically from the front controller, so it works without
        // cron; src/Support/Maintenance.php also exposes run() for a real cron
        // entry. All values are in seconds; 0 means "keep forever".
        'MAINTENANCE_ENABLED' => 'true',
        'MAINTENANCE_SWEEP_INTERVAL' => '3600',
        'MAINTENANCE_NONCE_RETENTION' => '3600',
        'MAINTENANCE_RATE_LIMIT_RETENTION' => '172800',
        'MAINTENANCE_CODE_RETENTION' => '86400',
        // Issued tokens are kept by default: an expired one still answers
        // /oauth/introspect with active=false, and the account page lists them.
        'MAINTENANCE_TOKEN_RETENTION' => '0',
        'AUDIT_LOG_RETENTION' => '0',

        // Lifetime of an emailed password-recovery link (seconds).
        'PASSWORD_RESET_TTL' => '1800',

        // bcrypt cost for mail app passwords. Dovecot verifies them with its
        // built-in {BLF-CRYPT} scheme, which is bcrypt.
        'MAIL_BCRYPT_COST' => '12',

        // Shared secret for the /oauth/mail/* endpoints used by a Dovecot host
        // that cannot reach the IdP database. Leave empty to disable them.
        'MAIL_AUTH_SECRET' => '',
        // Maildir home template; %d = domain, %n = local part, %u = full address.
        'MAIL_HOME_TEMPLATE' => '/var/mail/vhosts/%d/%n',
        'MAIL_UID' => '5000',
        'MAIL_GID' => '5000',
    ];

    public static function load(?string $path = null): void
    {
        if (self::$loaded) {
            return;
        }
        $path ??= IDP_ROOT . '/.env';
        $defaults = self::DEFAULTS;
        if (($defaults['LOG_DIR'] ?? '') === '') {
            $defaults['LOG_DIR'] = IDP_ROOT . '/storage/logs';
        }
        if (($defaults['OIDC_KEY_DIR'] ?? '') === '') {
            $defaults['OIDC_KEY_DIR'] = IDP_ROOT . '/storage/keys';
        }

        self::$items = array_merge($defaults, self::parse($path));
        if (trim((string) (self::$items['OIDC_ISSUER'] ?? '')) === '' && !empty(self::$items['APP_URL'])) {
            self::$items['OIDC_ISSUER'] = self::$items['APP_URL'];
        }
        self::$loaded = true;
    }

    /** @return array<string, string> */
    private static function parse(string $path): array
    {
        if (!is_file($path)) {
            return [];
        }
        $vars = [];
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $parts = explode('=', $line, 2);
            if (count($parts) !== 2) {
                continue;
            }
            $key = trim($parts[0]);
            $value = trim($parts[1]);
            // Strip surrounding quotes.
            if (strlen($value) >= 2) {
                $first = $value[0];
                $last = $value[strlen($value) - 1];
                if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                    $value = substr($value, 1, -1);
                }
            }
            $vars[$key] = $value;
        }
        return $vars;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        if (!self::$loaded) {
            self::load();
        }
        return array_key_exists($key, self::$items) ? self::$items[$key] : $default;
    }

    public static function set(string $key, mixed $value): void
    {
        if (!self::$loaded) {
            self::load();
        }
        self::$items[$key] = $value;
    }

    public static function bool(string $key, bool $default = false): bool
    {
        $value = self::get($key, $default);
        if (is_bool($value)) {
            return $value;
        }
        return in_array(strtolower((string) $value), ['1', 'true', 'yes', 'on'], true);
    }

    public static function int(string $key, int $default = 0): int
    {
        $value = self::get($key, $default);
        return is_numeric($value) ? (int) $value : $default;
    }

    public static function str(string $key, string $default = ''): string
    {
        $value = self::get($key, $default);
        return is_scalar($value) ? (string) $value : $default;
    }

    public static function isInstalled(): bool
    {
        return is_file(IDP_ROOT . '/.env') && Crypto::hasValidAppKey();
    }
}
