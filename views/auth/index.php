<?php

use Mcsog\Idp\Support\View;

/**
 * The one and only sign-in / account-recovery page.
 *
 * Signing in and recovering access are the same task, so they share this page
 * and only the visible section changes with $mode:
 *
 *   signin  - QQ bot (primary), linked providers, optional password sign-in
 *   recover - QQ bot, or an emailed single-use link
 *   reset   - set a new password (reached from the emailed link)
 *
 * @var string $mode
 * @var string $return
 * @var string|null $error
 * @var string|null $notice
 * @var list<array<string,mixed>> $providers
 * @var bool $sent
 * @var string $email
 * @var bool $mailConfigured
 * @var bool $qqFirst
 * @var string $clientId
 * @var string $appName
 * @var string $siteUrl
 * @var string $scopes
 * @var string $token
 * @var bool $valid
 * @var string $resetReturn
 * @var string|null $pageScript
 * @var bool|null $centered
 */

$bootstrap = [
    'mode' => $mode,
    'return' => $return,
    'error' => $error,
    'notice' => $notice,
    'providers' => array_values(array_map(static fn (array $p): array => [
        'key' => (string) $p['provider_key'],
        'name' => (string) $p['display_name'],
        // Some providers insist on their own button artwork (QQ Connect does),
        // so the button is the image itself when one is configured.
        'logo' => (string) ($p['logo_url'] ?? ''),
    ], $providers)),
    'sent' => (bool) $sent,
    'email' => (string) $email,
    'mailConfigured' => (bool) $mailConfigured,
    'qqFirst' => (bool) $qqFirst,
    // Which application this sign-in is for; empty for a plain sign-in.
    'clientId' => (string) ($clientId ?? ''),
    'appName' => (string) ($appName ?? ''),
    'siteUrl' => (string) ($siteUrl ?? ''),
    'scopes' => (string) ($scopes ?? ''),
    'token' => (string) $token,
    'valid' => (bool) $valid,
    'resetReturn' => (string) $resetReturn,
];
?>
<div id="auth-app"></div>

<?= View::data($bootstrap) ?>

<script type="text/x-template" id="tpl-auth">
<el-card>
  <el-alert v-if="error" type="error" show-icon :closable="false" :title="error" />
  <el-alert v-else-if="notice" type="info" show-icon :closable="false" :title="notice" />
  <el-alert v-if="mode === 'recover' && sent" type="info" show-icon :closable="false"
            title="如果该地址有对应账号，稍候将收到重置链接，若长时间未收到，请检查地址或垃圾箱" />

  <!-- Set a new password (arrived from the emailed link) ------------------- -->
  <template v-if="mode === 'reset'">
    <el-form v-if="valid" method="post" action="/reset" label-position="top">
      <input type="hidden" name="_csrf" :value="csrf">
      <input type="hidden" name="token" :value="token">
      <el-form-item label="新密码">
        <el-input name="password" type="password" show-password v-model="form.password1"
                  autocomplete="new-password" minlength="8" />
      </el-form-item>
      <el-form-item label="确认密码">
        <el-input name="password_confirm" type="password" show-password v-model="form.password2"
                  autocomplete="new-password" minlength="8" />
      </el-form-item>
      <el-button type="primary" native-type="submit">确认</el-button>
    </el-form>
    <p style="margin:16px 0 0"><el-link type="primary" href="/forgot">重新获取链接</el-link></p>
  </template>

  <!-- Sign in and recover -------------------------------------------------- -->
  <template v-else>
    <!-- Which site this sign-in is for, so two same-named applications are not
         interchangeable from the user's point of view. -->
    <p v-if="appName" class="el-text el-text--info" style="margin:0 0 12px">
      本次登录用于：<strong>{{ appName }}</strong><span v-if="siteUrl">（{{ siteUrl }}）</span>
    </p>

    <el-button type="primary" :loading="qq.busy" :disabled="qq.live" @click="startQq">
      {{ mode === 'recover' ? '用 QQ 机器人找回' : '用 QQ 机器人登录' }}
    </el-button>

    <!-- The page does not name the bot: whoever can use the bot already knows
         which account to message, and the number is not the IdP's business. -->
    <!--
      The code is read off this screen and typed into the bot chat, so it is the
      largest thing on the page, in a fixed-width face (the alphabet is
      unambiguous but mixed-case, so 8 must not look like B), selectable in one
      tap and copyable in one click, and it counts itself down instead of
      claiming a lifetime.

      The panel follows `login_requests.status` and stays on screen for the end
      states too, so "why did it stop working" is answered where the code is:
      `pending` waits for the robot, `verifying` waits for the person (the robot
      has answered with a verify code in the chat, so the login code is hidden
      there — re-sending it is the one thing that cannot help), `verified` is
      about to redirect, `expired` / `cancelled` / `consumed` are three
      different endings with three different next steps. While `live` is false
      the countdown, the copy button and the remarks are dropped — the button
      above is armed again.
    -->
    <div v-if="qq.code" class="login-code" :class="'is-' + qq.state">
      <p class="login-code__hint">{{ qq.hint }}</p>
      <div v-if="qqShowCode" class="login-code__row">
        <span class="login-code__value">{{ qq.code }}</span>
        <el-button class="login-code__copy" :disabled="!qq.live" @click="copyCode">
          <el-icon><CopyDocument /></el-icon>
          复制
        </el-button>
      </div>
      <div class="login-code__meta">
        <el-tag :type="qqTagType" size="small" effect="plain">{{ qq.status }}</el-tag>
        <span v-if="qq.live" class="login-code__left" :class="{ 'is-urgent': qq.secondsLeft <= 60 }">
          {{ qq.secondsLeft > 0 ? '剩余 ' + qqCountdown : '已失效' }}
        </span>
      </div>
      <p v-if="qq.live && qqShowCode" class="login-code__hint login-code__hint--muted">
        登录码区分大小写，仅用于本次登录
      </p>
    </div>

    <template v-if="mode === 'signin'">
      <template v-if="providers.length">
        <el-divider />
        <el-space direction="vertical" fill :size="8" style="width:100%">
          <template v-for="p in providers" :key="p.key">
            <!-- Artwork provided by the provider already carries the wording,
                 so nothing is printed next to it. -->
            <a v-if="p.logo" class="auth-provider-logo" :href="providerHref(p)">
              <img :src="p.logo" :alt="'使用 ' + p.name + ' 登录'">
            </a>
            <el-button v-else tag="a" :href="providerHref(p)">
              使用 {{ p.name }} 登录
            </el-button>
          </template>
        </el-space>
      </template>

      <el-divider>或</el-divider>

      <el-form method="post" action="/login" label-position="top">
        <input type="hidden" name="_csrf" :value="csrf">
        <input type="hidden" name="return" :value="returnTo">
        <el-form-item label="用户名或邮箱">
          <el-input name="identity" v-model="form.identity" autocomplete="username" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input name="password" type="password" show-password v-model="form.password"
                    autocomplete="current-password" />
        </el-form-item>
        <el-button native-type="submit">登录</el-button>
      </el-form>

      <p style="margin:16px 0 0"><el-link type="primary" href="/forgot">忘记密码？</el-link></p>
    </template>

    <template v-else>
      <el-divider>或</el-divider>

      <el-form method="post" action="/forgot" label-position="top">
        <input type="hidden" name="_csrf" :value="csrf">
        <el-form-item label="邮箱地址">
          <el-input name="email" type="email" v-model="form.email" autocomplete="email" />
        </el-form-item>
        <el-button native-type="submit">发送重置链接</el-button>
      </el-form>

      <p style="margin:16px 0 0"><el-link type="primary" href="/login">返回登录</el-link></p>
    </template>
  </template>
</el-card>
</script>
