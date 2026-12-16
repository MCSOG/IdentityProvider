<?php

use Mcsog\Idp\Domain\SessionManager;
use Mcsog\Idp\Support\Config;
use Mcsog\Idp\Support\Csrf;

/**
 * The page shell. Every page uses it, so they all get the same Element Plus
 * bundle, the same header and the same theme; only the width changes.
 *
 * The top left shows the name of the page you are on, not the product name —
 * the product name is in the <title>.
 *
 * @var string $content
 * @var string|null $pageTitle
 * @var string|null $pageScript basename under /assets/js, e.g. "account.js"
 * @var bool|null $centered
 * @var array<string, mixed>|null $seo optional SEO / GEO metadata
 */
$currentUser = SessionManager::user();
$appName = Config::str('APP_NAME');
$baseUrl = rtrim(Config::str('APP_URL'), '/');
$pageScript = $pageScript ?? null;
$centered = $centered ?? false;

// Fail-safe SEO/GEO defaults: private, authenticated and transactional pages
// default to noindex so sensitive URLs are never accidentally indexed.
$seo = is_array($seo ?? null) ? $seo : [];
$titleHead = (string) ($seo['title'] ?? ($pageTitle ?? $appName));
$fullTitle = $titleHead === $appName ? $appName : ($titleHead . ' · ' . $appName);
$description = (string) ($seo['description'] ?? ($appName . ' — 基于 OpenID Connect 1.0 与 OAuth 2.1 的统一身份认证与单点登录（SSO）平台。'));
$robots = (string) ($seo['robots'] ?? 'noindex, nofollow, noarchive');
$canonical = isset($seo['canonical']) && is_string($seo['canonical']) && $seo['canonical'] !== '' ? $seo['canonical'] : null;
$ogType = (string) ($seo['ogType'] ?? 'website');
$ogImage = $baseUrl . '/MCSOG.png';
$jsonLd = is_array($seo['jsonLd'] ?? null) ? $seo['jsonLd'] : null;
$noscriptSummary = (string) ($seo['noscriptSummary'] ?? '');

if (!headers_sent() && str_contains(strtolower($robots), 'noindex')) {
    header('X-Robots-Tag: ' . $robots);
}
?>
<!DOCTYPE html>
<html lang="zh-CN" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="<?= e(Csrf::token()) ?>">
<meta name="description" content="<?= e($description) ?>">
<meta name="robots" content="<?= e($robots) ?>">
<meta name="theme-color" content="#141414">
<title><?= e($fullTitle) ?></title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="apple-touch-icon" href="/MCSOG.png">
<?php if ($canonical !== null): ?>
<link rel="canonical" href="<?= e($canonical) ?>">
<?php endif; ?>
<link rel="alternate" type="text/plain" title="LLMs.txt" href="<?= e($baseUrl . '/llms.txt') ?>">
<link rel="describedby" type="application/json" title="OpenID Connect Discovery" href="<?= e($baseUrl . '/.well-known/openid-configuration') ?>">

<!-- Open Graph / Social & AI snippet metadata -->
<meta property="og:site_name" content="<?= e($appName) ?>">
<meta property="og:locale" content="zh_CN">
<meta property="og:type" content="<?= e($ogType) ?>">
<meta property="og:title" content="<?= e($fullTitle) ?>">
<meta property="og:description" content="<?= e($description) ?>">
<?php if ($canonical !== null): ?>
<meta property="og:url" content="<?= e($canonical) ?>">
<?php endif; ?>
<meta property="og:image" content="<?= e($ogImage) ?>">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="<?= e($fullTitle) ?>">
<meta name="twitter:description" content="<?= e($description) ?>">
<meta name="twitter:image" content="<?= e($ogImage) ?>">
<?php if ($jsonLd !== null): ?>
<script type="application/ld+json"><?= json_encode($jsonLd, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<?php endif; ?>

<!-- Frontend libraries, served from jsd.onmicrosoft.cn CDN (no build step). -->
<link rel="dns-prefetch" href="https://jsd.onmicrosoft.cn">
<link rel="preconnect" href="https://jsd.onmicrosoft.cn" crossorigin>
<link rel="stylesheet" href="https://jsd.onmicrosoft.cn/npm/element-plus@2.14.7/dist/index.css">
<link rel="stylesheet" href="https://jsd.onmicrosoft.cn/npm/element-plus@2.14.7/theme-chalk/dark/css-vars.css">
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<header class="app-header">
  <span class="app-brand"><?= e($pageTitle ?? $appName) ?></span>
  <span class="app-spacer"></span>
  <?php if ($currentUser !== null): ?>
    <span class="el-text el-text--info"><?= e((string) $currentUser['username']) ?></span>
    <form method="post" action="/logout" style="margin:0">
      <input type="hidden" name="_csrf" value="<?= e(Csrf::token()) ?>">
      <button class="el-button el-button--small" type="submit">退出登录</button>
    </form>
  <?php endif; ?>
</header>

<main class="app-main">
  <div class="<?= $centered ? 'app-narrow' : '' ?>">
<?= $content ?>
    <noscript>
      <section style="padding:16px;border:1px solid #303030;border-radius:6px;margin-top:16px;">
        <h1><?= e($fullTitle) ?></h1>
        <p><?= e($noscriptSummary !== '' ? $noscriptSummary : $description) ?></p>
        <p>本页面需要启用 JavaScript 以加载交互界面。</p>
        <nav aria-label="快捷入口">
          <a href="/login">统一登录</a> ·
          <a href="/forgot">找回账号</a> ·
          <a href="/.well-known/openid-configuration">OIDC 发现文档</a> ·
          <a href="/llms.txt">服务说明 (llms.txt)</a>
        </nav>
      </section>
    </noscript>
  </div>
</main>

<script src="https://jsd.onmicrosoft.cn/npm/vue@3.5.43/dist/vue.global.prod.js"></script>
<script src="https://jsd.onmicrosoft.cn/npm/element-plus@2.14.7/dist/index.full.min.js"></script>
<script src="https://jsd.onmicrosoft.cn/npm/@element-plus/icons-vue@2.3.2/dist/index.iife.min.js"></script>
<script src="https://jsd.onmicrosoft.cn/npm/axios@1.20.0/dist/axios.min.js"></script>
<script src="/assets/js/idp-common.js"></script>
<?php if ($pageScript !== null): ?>
<script src="/assets/js/<?= e($pageScript) ?>"></script>
<?php endif; ?>
</body>
</html>
