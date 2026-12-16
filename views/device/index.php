<?php

use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\View;

/**
 * The one device-authorization page (RFC 8628).
 *
 * Asking for the code, reporting a bad code and confirming success are three
 * states of the same screen, so they share this template. When the code
 * resolves, the page also lists the scopes the device is asking for — pressing
 * the button is the user's consent, so it has to be an informed one.
 *
 * @var string $userCode
 * @var array<string,mixed>|null $user
 * @var string|null $error
 * @var bool $success
 * @var bool|null $confirm
 * @var string $clientName
 * @var list<string>|null $scopes
 * @var list<array<string,mixed>>|null $mailboxes
 * @var string|null $pageScript
 * @var bool|null $centered
 */

$confirm = (bool) ($confirm ?? false);
$mailboxes = $mailboxes ?? [];
$mailboxItems = array_values(array_map(static fn (array $mailbox): array => [
    'address' => (string) $mailbox['address'],
], $mailboxes));

$bootstrap = [
    'userCode' => (string) $userCode,
    'username' => $user === null ? null : (string) $user['username'],
    'error' => $error,
    'success' => (bool) $success,
    'confirm' => $confirm,
    'clientName' => (string) $clientName,
    'scopes' => array_values(array_map(static fn (string $scope): array => [
        'key' => $scope,
        'description' => Scope::describe([$scope]),
    ], $scopes ?? [])),
    'mailboxes' => $mailboxItems,
    'mailAddress' => $mailboxItems !== [] ? $mailboxItems[0]['address'] : '',
    'loginHref' => '/login?return=' . rawurlencode('/device?user_code=' . rawurlencode((string) $userCode)),
];
?>
<div id="device-app"></div>

<?= View::data($bootstrap) ?>

<script type="text/x-template" id="tpl-device">
<el-card>
  <el-alert v-if="error" type="error" show-icon :closable="false" :title="error" />

  <!-- Done: the device may collect its token now. -->
  <template v-if="success">
    <el-alert type="success" show-icon :closable="false" :title="clientName + ' 已绑定'">
      登录完成，你可以关闭此窗口，回到设备继续
    </el-alert>
    <p style="margin:16px 0 0"><el-link type="primary" href="/account">前往我的账号</el-link></p>
  </template>

  <!-- 尚未登录。 -->
  <template v-else-if="username === null">
    <el-alert type="info" show-icon :closable="false" title="请先登录">
      请先<el-link type="primary" :href="loginHref">登录</el-link>后再继续
    </el-alert>
  </template>

  <!-- 第二步：确认设备授权（展示客户端名称、作用域及可选邮箱）。 -->
  <template v-else-if="confirm">
    <p><strong>{{ clientName }}</strong> 请求在设备上使用你的账号（设备码：<code>{{ userCode }}</code>），并希望访问：</p>
    <el-descriptions v-if="scopes.length" :column="1" border size="small" style="margin-bottom:20px">
      <el-descriptions-item v-for="s in scopes" :key="s.key" :label="s.key">{{ s.description }}</el-descriptions-item>
    </el-descriptions>

    <el-form method="post" action="/device" label-position="top">
      <input type="hidden" name="_csrf" :value="csrf">
      <input type="hidden" name="submit" value="1">
      <input type="hidden" name="confirm" value="1">
      <input type="hidden" name="user_code" :value="userCode">

      <el-form-item v-if="mailboxes.length" label="邮箱">
        <select name="mail_address" v-model="mailAddress" class="el-input__inner"
                style="width:100%;height:32px;padding:0 11px;border:1px solid var(--el-border-color);border-radius:var(--el-border-radius-base);background:var(--el-fill-color-blank);color:var(--el-text-color-regular)">
          <option v-for="m in mailboxes" :key="m.address" :value="m.address">{{ m.address }}</option>
        </select>
      </el-form-item>

      <el-space :size="12">
        <el-button type="primary" native-type="submit" name="action" value="allow">同意授权</el-button>
        <el-button native-type="submit" name="action" value="deny">拒绝</el-button>
      </el-space>
    </el-form>
  </template>

  <!-- 第一步：输入设备码查询请求。 -->
  <template v-else>
    <el-form method="post" action="/device" label-position="top">
      <input type="hidden" name="_csrf" :value="csrf">
      <input type="hidden" name="submit" value="1">
      <el-form-item label="设备码">
        <el-input name="user_code" v-model="userCode" placeholder="ABCD-EFGH" autocomplete="off" />
      </el-form-item>
      <el-button type="primary" native-type="submit">下一步</el-button>
    </el-form>
  </template>
</el-card>
</script>
