<?php
declare(strict_types=1);

namespace Mcsog\Idp\Http\Controllers;

use Mcsog\Idp\Support\Config;

/**
 * Search Engine Optimization (SEO) and Generative Engine Optimization (GEO)
 * discovery endpoints:
 *
 *   GET /robots.txt   — crawler access policy (protects private/OAuth paths)
 *   GET /sitemap.xml  — canonical public entry URLs
 *   GET /llms.txt     — concise, structured Markdown overview for AI/LLM agents
 *
 * All URLs and site names are derived dynamically from Config so the project
 * works on any host without hardcoded domain names.
 */
final class SeoController
{
    public function robots(): void
    {
        $base = rtrim(Config::str('APP_URL'), '/');
        $lines = [
            'User-agent: *',
            'Allow: /login',
            'Allow: /forgot',
            'Allow: /forgot/qq',
            'Allow: /.well-known/openid-configuration',
            'Allow: /.well-known/oauth-authorization-server',
            'Allow: /llms.txt',
            'Allow: /sitemap.xml',
            '',
            '# Private, authenticated, API and transactional paths must not be indexed.',
            'Disallow: /admin',
            'Disallow: /account',
            'Disallow: /oauth/',
            'Disallow: /oidc/',
            'Disallow: /headless/',
            'Disallow: /auth/',
            'Disallow: /device',
            'Disallow: /reset',
            'Disallow: /logout',
            'Disallow: /install.php',
            '',
            'Sitemap: ' . $base . '/sitemap.xml',
            '',
        ];

        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        echo implode("\n", $lines);
    }

    public function sitemap(): void
    {
        $base = rtrim(Config::str('APP_URL'), '/');
        $urls = [
            ['loc' => $base . '/login', 'changefreq' => 'weekly', 'priority' => '1.0'],
            ['loc' => $base . '/forgot', 'changefreq' => 'monthly', 'priority' => '0.6'],
            ['loc' => $base . '/forgot/qq', 'changefreq' => 'monthly', 'priority' => '0.6'],
        ];

        $xml = ['<?xml version="1.0" encoding="UTF-8"?>'];
        $xml[] = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">';
        foreach ($urls as $u) {
            $xml[] = '  <url>';
            $xml[] = '    <loc>' . htmlspecialchars($u['loc'], ENT_XML1 | ENT_QUOTES, 'UTF-8') . '</loc>';
            $xml[] = '    <changefreq>' . $u['changefreq'] . '</changefreq>';
            $xml[] = '    <priority>' . $u['priority'] . '</priority>';
            $xml[] = '  </url>';
        }
        $xml[] = '</urlset>';

        header('Content-Type: application/xml; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        echo implode("\n", $xml) . "\n";
    }

    /**
     * GEO (Generative Engine Optimization) manifest following the llms.txt
     * convention: gives AI search engines and developer assistants an accurate,
     * citation-ready summary of this OpenID Connect / OAuth 2.1 Identity Provider.
     */
    public function llms(): void
    {
        $appName = Config::str('APP_NAME', 'MCSOG统一身份认证');
        $base = rtrim(Config::str('APP_URL'), '/');
        $issuer = rtrim(Config::str('OIDC_ISSUER', $base), '/');

        $md = <<<MD
# {$appName}

> {$appName} 是一个基于 OpenID Connect 1.0、OAuth 2.0 与 OAuth 2.1 标准的统一身份认证与单点登录（SSO / Identity Provider）平台，提供安全的一次登录、跨应用授权与账户自助管理服务。

## 核心能力

- **协议标准**：OpenID Connect (OIDC) 1.0、OAuth 2.0、OAuth 2.1（按客户端配置协议档案）、PKCE (`S256`)、Device Authorization Grant (RFC 8628)、Token Introspection (RFC 7662) 与 Token Revocation (RFC 7009)。
- **认证方式**：QQ 机器人扫码/登录码认证、账户密码认证（Argon2id）、第三方 OAuth 账号登录与绑定（GitHub / Google / Microsoft / QQ / 自定义 OAuth 提供商）。
- **安全特性**：刷新令牌自动轮换与重用检测、服务端绑定的授权同意事务、多联系邮箱与验证管理、全设备会话管理与签名登出回调、邮件应用专用密码。

## 公开用户入口

- [统一登录]({$base}/login): 登录 {$appName} 或继续完成第三方应用 SSO 授权。
- [找回账号与重置密码]({$base}/forgot): 通过已验证主邮箱发送单次重置链接找回密码。
- [QQ 找回账号]({$base}/forgot/qq): 通过 QQ 机器人验证本人身份并重设密码。

## 机器可读发现端点（OIDC / OAuth Discovery）

- **Issuer**: `{$issuer}`
- [OpenID Connect Discovery]({$base}/.well-known/openid-configuration): OIDC 1.0 自动发现元数据（JSON）。
- [OAuth 2.0 Authorization Server Metadata]({$base}/.well-known/oauth-authorization-server): RFC 8414 授权服务器元数据（JSON）。
- [JSON Web Key Set (JWKS)]({$base}/.well-known/jwks.json): ID Token 验签公钥集（RS256）。

## 支持的权限范围（Scopes）

- `openid`: OpenID Connect 基础身份标识（`sub`）。
- `profile`: 基本资料（昵称、头像等）。
- `email`: 账户主联系邮箱与验证状态。
- `qq`: 绑定的 QQ 号标识。
- `mail`: 管理员分配的邮箱账号身份。
- `offline_access`: 签发支持轮换的离线刷新令牌（`refresh_token`）。

## 抓取与隐私边界

- 公开页面（`/login`、`/forgot`、`/forgot/qq`）及 `.well-known/*` 发现文档允许索引与引用。
- 用户中心（`/account`）、管理后台（`/admin`）、OAuth 授权交互（`/oauth/*`、`/device`）及一次性令牌页面（`/reset`）均为私有或事务性页面，禁止抓取与索引。
MD;

        header('Content-Type: text/markdown; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        echo $md . "\n";
    }
}
