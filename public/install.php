<?php
/**
 * MCSOG IdP — web installer.
 *
 * Writes .env, applies database/install.sql (its schema part) and creates the
 * first admin user.
 * Disabled automatically once .env exists.
 */

declare(strict_types=1);

use Mcsog\Idp\Support\Config;

// Existing files are served by the web server directly (see the RewriteCond in
// public/apache.conf.example), so this page can be reached without /index.php
// having loaded the bootstrap — and without it nothing below resolves.
// `require_once` is a no-op when index.php already required it.
require_once __DIR__ . '/../src/bootstrap.php';

header('X-Robots-Tag: noindex, nofollow, noarchive');

if (Config::isInstalled()) {
    http_response_code(403);
    echo 'Already installed. Delete .env if you intend to reinstall.';
    return;
}

$root = dirname(__DIR__);
$envPath = $root . '/.env';
$errors = [];
$done = false;

if (session_status() !== PHP_SESSION_ACTIVE) {
    $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? null) === '443');
    session_start([
        'cookie_httponly' => true,
        'cookie_samesite' => 'Lax',
        'cookie_secure' => $isHttps,
    ]);
}
if (empty($_SESSION['install_csrf']) || !is_string($_SESSION['install_csrf'])) {
    $_SESSION['install_csrf'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['install_csrf'];

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $postedCsrf = (string) ($_POST['csrf_token'] ?? '');
    if ($postedCsrf === '' || !hash_equals($csrfToken, $postedCsrf)) {
        $errors[] = '表单令牌无效或已过期，请刷新页面后重试。';
    }

    $dbHost = trim((string) ($_POST['db_host'] ?? '127.0.0.1'));
    $dbPort = trim((string) ($_POST['db_port'] ?? '3306'));
    $dbName = trim((string) ($_POST['db_name'] ?? 'mcsog_idp'));
    $dbUser = trim((string) ($_POST['db_user'] ?? ''));
    $dbPass = (string) ($_POST['db_pass'] ?? '');
    $appUrl = rtrim(trim((string) ($_POST['app_url'] ?? '')), '/');
    $adminUser = trim((string) ($_POST['admin_user'] ?? 'admin'));
    $adminEmail = trim((string) ($_POST['admin_email'] ?? ''));
    $adminPass = (string) ($_POST['admin_pass'] ?? '');

    if ($dbName === '' || $dbUser === '') {
        $errors[] = '数据库名与数据库用户为必填项。';
    }
    if (!ctype_digit($dbPort) || (int) $dbPort < 1 || (int) $dbPort > 65535) {
        $errors[] = '数据库端口必须是 1 到 65535 之间的整数。';
    }
    if ($appUrl === '' || !filter_var($appUrl, FILTER_VALIDATE_URL)) {
        $errors[] = '请填写有效的站点地址（例如 https://id.example.com）。';
    }
    if ($adminEmail !== '' && !filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
        $errors[] = '管理员邮箱地址无效。';
    }
    if (strlen($adminPass) < 8) {
        $errors[] = '管理员密码至少需要 8 个字符。';
    }
    foreach ([$dbHost, $dbPort, $dbName, $dbUser, $dbPass, $appUrl] as $envValue) {
        if (preg_match('/[\r\n\0]/', $envValue) === 1) {
            $errors[] = '配置项不能包含换行符或控制字符。';
            break;
        }
    }

    if ($errors === []) {
        $lockDir = $root . '/storage';
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0775, true);
        }
        $lockHandle = @fopen($lockDir . '/.install.lock', 'c+');
        if ($lockHandle === false) {
            @error_log('mcsog-idp installer: cannot open lock file in ' . $lockDir);
            $errors[] = '安装失败，无法创建安装锁文件，请检查 storage 目录权限。';
        } else {
            try {
                if (!flock($lockHandle, LOCK_EX | LOCK_NB)) {
                    $errors[] = '安装正在进行中，请稍候重试。';
                } elseif (is_file($envPath)) {
                    $errors[] = '系统已完成安装，请刷新页面。';
                } else {
                    // Same failure semantics as src/Support/Database.php: an error throws,
                    // it never comes back as a false that a loop could sail past.
                    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

                    $link = mysqli_init();
                    $link->options(MYSQLI_OPT_INT_AND_FLOAT_NATIVE, 1);
                    $link->real_connect($dbHost, $dbUser, $dbPass, $dbName, (int) $dbPort);
                    $link->set_charset('utf8mb4');

                    $schema = file_get_contents($root . '/database/install.sql');
                    if ($schema === false) {
                        throw new RuntimeException('Cannot read database/install.sql');
                    }
                    // The installer only executes the schema section above the marker;
                    // any optional administrator reference below it is skipped.
                    $cut = strpos($schema, '-- ##### MCSOG-INSTALLER-END #####');
                    if ($cut !== false) {
                        $schema = substr($schema, 0, $cut);
                    }
                    // One statement at a time: mysqli::query() does not run a string
                    // holding several statements.
                    $statements = preg_split('/;\s*[\r\n]+/', $schema) ?: [];
                    foreach ($statements as $statement) {
                        $statement = trim($statement);
                        if ($statement === '') {
                            continue;
                        }
                        // A chunk holding nothing but comments is not a statement:
                        // MySQL answers "Query was empty" and the installer would stop.
                        if (trim((string) preg_replace('/^\s*--.*$/m', '', $statement)) === '') {
                            continue;
                        }
                        $link->query($statement);
                    }

                    $appKey = 'base64:' . base64_encode(random_bytes(32));

                    // Create the first admin user BEFORE writing .env so a failed
                    // account creation never permanently locks out the installer.
                    require_once $root . '/src/Support/Database.php';
                    require_once $root . '/src/Support/Crypto.php';
                    require_once $root . '/src/Domain/UserRepository.php';
                    Config::set('DB_HOST', $dbHost);
                    Config::set('DB_PORT', $dbPort);
                    Config::set('DB_NAME', $dbName);
                    Config::set('DB_USER', $dbUser);
                    Config::set('DB_PASS', $dbPass);
                    Config::set('APP_KEY', $appKey);

                    \Mcsog\Idp\Domain\UserRepository::create($adminUser, $adminEmail !== '' ? $adminEmail : ($adminUser . '@localhost'), $adminPass, 'admin');

                    $env = <<<ENV
APP_DEBUG=false
APP_NAME="MCSOG统一身份认证"
APP_URL={$appUrl}
APP_TIMEZONE=UTC
APP_KEY={$appKey}

# A user's consent for an application ages out after this many seconds without
# being used: the next sign-in asks for confirmation again. 0 = never expires.
CONSENT_TTL=7776000

DB_HOST={$dbHost}
DB_PORT={$dbPort}
DB_NAME={$dbName}
DB_USER={$dbUser}
DB_PASS="{$dbPass}"

SESSION_NAME=mcsog_idp_session
# 30 days idle: the IdP session is the SSO anchor, so closing the browser must
# not sign the user out. Renewed on every request, and never longer than the
# hard ceiling below.
SESSION_TTL=2592000
# Hard ceiling on how long a session may be kept alive by activity. Sliding
# renewal never extends past this, so a stolen cookie cannot live forever.
# 0 = no ceiling.
SESSION_ABSOLUTE_TTL=7776000
# Leave empty to derive `Secure` from APP_URL / the live request. Set to 0 only
# for plain-http local development.
SESSION_COOKIE_SECURE=
# Leave empty for host-only cookies (works on any domain). Set to a shared
# parent domain (e.g. .example.com) only when SSO must span sibling subdomains.
SESSION_COOKIE_DOMAIN=

# false = signing out of the IdP does not sign the user out of applications.
# Only the user center's "sign out everywhere" revokes everything.
SESSION_BOUND_TOKENS=false

# Trust X-Forwarded-* headers. Set true when the web server terminates TLS and
# proxies to php-fpm (the public/*.conf.example files expect it): PHP never sees
# HTTPS=on there and REMOTE_ADDR is the proxy, so without this every visitor
# shares one rate-limit bucket and one audit-log IP. See README.md.
TRUST_PROXY=false
# Comma-separated trusted proxy IPs/CIDRs (e.g. 127.0.0.1,::1,10.0.0.0/8).
TRUSTED_PROXIES=

# Housekeeping for the tables that only ever grow. Runs opportunistically from
# the front controller, so it works without cron; a real cron entry can instead
# call Maintenance::run() every hour. All values are seconds, 0 = keep forever.
MAINTENANCE_ENABLED=true
MAINTENANCE_SWEEP_INTERVAL=3600
MAINTENANCE_NONCE_RETENTION=3600
MAINTENANCE_RATE_LIMIT_RETENTION=172800
MAINTENANCE_CODE_RETENTION=86400
MAINTENANCE_TOKEN_RETENTION=0
AUDIT_LOG_RETENTION=0

# Primary sign-in method: accounts are created by the QQ bot on first sign-in.
# Profile fields every account must have before a flow can continue.
# Collected lazily (e.g. right before an authorization consent screen).
REQUIRED_PROFILE_FIELDS=nickname

# Password recovery by email. Leave MAIL_HOST empty to log the links instead.
MAIL_HOST=
MAIL_PORT=587
MAIL_USER=
MAIL_PASS=
MAIL_FROM=no-reply@example.com
MAIL_FROM_NAME="MCSOG统一身份认证"
MAIL_ENCRYPTION=tls
# When MAIL_HOST is empty the reset links are logged. Set true to also write the
# message body to storage/logs/mail-outbox-*.log (mode 0600) so a fresh install
# can be completed without a mail server. Keep false in production.
MAIL_LOG_BODY=false
# bcrypt cost for mail app passwords (Dovecot verifies them as {BLF-CRYPT}).
MAIL_BCRYPT_COST=12
# Shared secret for /oauth/mail/* (Dovecot on another host, no DB access).
# Leave empty to disable those endpoints.
MAIL_AUTH_SECRET=
MAIL_HOME_TEMPLATE=/var/mail/vhosts/%d/%n
MAIL_UID=5000
MAIL_GID=5000

# OAuth 2.0 and OAuth 2.1 share these endpoints; each client picks a protocol
# version in Admin -> Applications. 'oauth2' = complete RFC 6749 (every response
# type and grant, PKCE required by default). 'oauth21' = RFC 9700 (code only,
# PKCE always required).
# PKCE uses a fixed S256 challenge, the only thing that stops authorization-code
# interception for a public client. Set OAUTH2_REQUIRE_PKCE=false only for a
# legacy *confidential* client that genuinely cannot do it.
OAUTH2_REQUIRE_PKCE=true
OAUTH21_REQUIRE_PKCE=true

OIDC_ISSUER={$appUrl}
OIDC_KEY_DIR={$root}/storage/keys

# Link a brand-new third-party identity to an existing account by e-mail address
# alone. Off by default: an attacker who controls a provider account carrying a
# victim's address would otherwise take that account over. With it on, only a
# provider-asserted verified address is used.
EXTERNAL_LOGIN_EMAIL_MATCH=false

# Allow server-to-server callback URLs (logout notifications) that point at
# loopback/private addresses. Off by default; only for local development.
ALLOW_PRIVATE_CALLBACKS=false
ENV;

                    $tmpEnvPath = $envPath . '.tmp.' . bin2hex(random_bytes(8));
                    if (@file_put_contents($tmpEnvPath, $env, LOCK_EX) === false) {
                        @unlink($tmpEnvPath);
                        throw new RuntimeException('Cannot write temporary .env — check directory permissions.');
                    }
                    @chmod($tmpEnvPath, 0600);
                    if (!@rename($tmpEnvPath, $envPath)) {
                        @unlink($tmpEnvPath);
                        throw new RuntimeException('Cannot finalize .env — check directory permissions.');
                    }
                    @chmod($envPath, 0600);

                    unset($_SESSION['install_csrf']);
                    $done = true;
                }
            } catch (Throwable $e) {
                // Never echo raw exception text: it can carry DSNs, credentials,
                // absolute paths and SQL fragments. Keep the detail in the log.
                @error_log('mcsog-idp installer: ' . $e->getMessage());
                $errors[] = '安装失败，详情请查看服务器错误日志。';
            } finally {
                @flock($lockHandle, LOCK_UN);
                @fclose($lockHandle);
            }
        }
    }
}
?><!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>安装 · MCSOG ID</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;padding:48px 16px}
.card{background:#1e293b;border-radius:16px;padding:32px;max-width:640px;width:100%;box-shadow:0 20px 40px rgba(0,0,0,.4)}
h1{margin:0 0 8px;font-size:22px}
p.muted{color:#94a3b8;font-size:14px;margin-top:0}
label{display:block;margin:14px 0 4px;font-size:13px;color:#cbd5e1}
input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0}
button{margin-top:22px;width:100%;padding:12px;border:0;border-radius:8px;background:#6366f1;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button:hover{background:#4f46e5}
.err{background:#7f1d1d;color:#fee2e2;padding:10px 12px;border-radius:8px;margin:8px 0;font-size:14px}
.ok{background:#14532d;color:#dcfce7;padding:16px;border-radius:8px}
.row{display:flex;gap:12px}
.row>div{flex:1}
code{background:#0f172a;padding:2px 6px;border-radius:4px}
</style>
</head>
<body>
<div class="card">
<?php if ($done): ?>
    <h1>安装完成</h1>
    <div class="ok">
        <p>IdP 已完成配置，管理员账号已创建。</p>
        <p>接下来：</p>
        <ol>
            <li>打开 <a href="<?= e($appUrl ?? '') ?>/admin" style="color:#a5b4fc">/admin</a> 并登录。</li>
            <li>创建第一个 OAuth 客户端。</li>
            <li>更多配置与集成说明请参阅 <code>README.md</code>。</li>
        </ol>
    </div>
<?php else: ?>
    <h1>MCSOG ID · 安装向导</h1>
    <p class="muted">创建数据库表结构及第一个管理员账号。</p>
    <?php foreach ($errors as $error): ?>
        <div class="err"><?= e($error) ?></div>
    <?php endforeach; ?>
    <form method="post">
        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
        <label>站点地址</label>
        <input name="app_url" value="<?= e($_POST['app_url'] ?? 'https://id.example.com') ?>" required>
        <div class="row">
            <div><label>数据库主机</label><input name="db_host" value="<?= e($_POST['db_host'] ?? '127.0.0.1') ?>"></div>
            <div><label>数据库端口</label><input name="db_port" value="<?= e($_POST['db_port'] ?? '3306') ?>"></div>
        </div>
        <label>数据库名</label><input name="db_name" value="<?= e($_POST['db_name'] ?? 'mcsog_idp') ?>" required>
        <label>数据库用户</label><input name="db_user" value="<?= e($_POST['db_user'] ?? '') ?>" required>
        <label>数据库密码</label><input type="password" name="db_pass" value="">
        <hr style="border-color:#334155;margin:24px 0">
        <label>管理员用户名</label><input name="admin_user" value="<?= e($_POST['admin_user'] ?? 'admin') ?>" required>
        <label>管理员邮箱</label><input name="admin_email" value="<?= e($_POST['admin_email'] ?? '') ?>">
        <label>管理员密码</label><input type="password" name="admin_pass" required minlength="8">
        <button type="submit">开始安装</button>
    </form>
<?php endif; ?>
</div>
</body>
</html>
