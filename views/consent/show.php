<?php

use Mcsog\Idp\OAuth\Scope;
use Mcsog\Idp\Support\View;

/**
 * The authorization page: the consent screen, and the error state for a request
 * that cannot be served at all.
 *
 * The error path renders this same template, so the variables below are
 * normalised first — only $error / $errorDescription are set in that case.
 *
 * @var array<string,mixed>|null $client
 * @var array<string,mixed>|null $user
 * @var string|null $displayName
 * @var list<string>|null $scopes
 * @var array<string,string>|null $params
 * @var list<array<string,mixed>>|null $mailboxes
 * @var string|null $error
 * @var string|null $errorDescription
 * @var string|null $pageScript
 * @var bool|null $centered
 */

$error = $error ?? null;
$errorDescription = $errorDescription ?? '';
$client = $client ?? [];
$scopes = $scopes ?? [];
$params = $params ?? [];
$consentTx = (string) ($consentTx ?? ($params['consent_tx'] ?? ''));
unset($params['consent_tx']);
$mailboxes = $mailboxes ?? [];

$bootstrap = [
    'error' => $error,
    'errorDescription' => (string) $errorDescription,
    'clientName' => (string) ($client['name'] ?? $client['client_id'] ?? ''),
    'displayName' => (string) ($displayName ?? ($user['username'] ?? '')),
    'scopes' => array_values(array_map(static fn (string $scope): array => [
        'key' => $scope,
        'description' => Scope::describe([$scope]),
    ], $scopes)),
    'consentTx' => $consentTx,
    'params' => $params,
    'mailboxes' => array_values(array_map(static fn (array $mailbox): array => [
        'address' => (string) $mailbox['address'],
    ], $mailboxes)),
];
?>
<div id="consent-app"></div>

<?= View::data($bootstrap) ?>

<script type="text/x-template" id="tpl-consent">
<el-card>
  <!-- The request itself is unusable, so there is nothing to consent to. -->
  <template v-if="error">
    <el-alert type="error" show-icon :closable="false" :title="error" :description="errorDescription" />
    <p style="margin:16px 0 0"><el-link type="primary" href="/account">返回我的账号</el-link></p>
  </template>

  <template v-else>
    <p><strong>{{ clientName }}</strong> 希望访问你的账号（{{ displayName }}）。</p>

    <el-descriptions :column="1" border size="small" style="margin-bottom:20px">
      <el-descriptions-item v-for="s in scopes" :key="s.key" :label="s.key">{{ s.description }}</el-descriptions-item>
    </el-descriptions>

    <!-- One form; the button that is pressed decides allow vs deny. -->
    <el-form method="post" action="/oauth/authorize/decision" label-position="top">
      <input type="hidden" name="_csrf" :value="csrf">
      <input type="hidden" name="consent_tx" :value="consentTx">
      <input v-for="(value, key) in params" :key="key" type="hidden" :name="key" :value="value">

      <el-form-item v-if="wantsMail && mailboxes.length" label="邮箱">
        <el-select v-model="mailAddress" style="width:100%">
          <el-option v-for="m in mailboxes" :key="m.address" :value="m.address" :label="m.address" />
        </el-select>
        <input type="hidden" name="mail_address" :value="mailAddress">
      </el-form-item>

      <el-space :size="12">
        <el-button type="primary" native-type="submit" name="action" value="allow">同意授权</el-button>
        <el-button native-type="submit" name="action" value="deny">拒绝</el-button>
      </el-space>
    </el-form>
  </template>
</el-card>
</script>
