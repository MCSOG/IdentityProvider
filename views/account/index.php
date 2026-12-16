<?php

use Mcsog\Idp\Support\View;

/** @var array<string,mixed> $user */
/** @var array<string,mixed> $profile */
/** @var bool $canDevelop */
/** @var list<string> $missingProfile */
/** @var array<string,string> $profileLabels */
/** @var list<string> $requiredFields */
/** @var int $usernameMin */
/** @var int $usernameMax */
/** @var array<string,mixed> $task */
/** @var bool $focusPassword */
/** @var string|null $pageScript */
/** @var bool|null $centered */

$bootstrap = [
    'user' => [
        'id' => (int) $user['id'],
        'username' => (string) $user['username'],
        'email' => $user['email'],
        'qq_id' => $user['qq_id'] === null ? null : (int) $user['qq_id'],
        'role' => (string) $user['role'],
        'has_password' => !empty($user['password_hash']),
        'created_at' => (string) $user['created_at'],
    ],
    'profile' => [
        'nickname' => (string) ($profile['nickname'] ?? ''),
        'avatar_url' => (string) ($profile['avatar_url'] ?? ''),
        'bio' => (string) ($profile['bio'] ?? ''),
    ],
    'canDevelop' => (bool) $canDevelop,
    'missingProfile' => array_values($missingProfile),
    'prefixLabels' => $profileLabels,
    'usernameMin' => $usernameMin,
    'usernameMax' => $usernameMax,
    // Lazy completion: shown as a banner on this page instead of a page of its
    // own, so every piece of account data is edited in one place.
    'task' => $task,
    'focusPassword' => (bool) $focusPassword,
    'canResetWithoutCurrent' => (bool) ($canResetWithoutCurrent ?? false),
];
?>
<div id="account-app"></div>

<?= View::data($bootstrap) ?>

<script type="text/x-template" id="tpl-account">
<div>
  <el-alert v-if="missingProfile.length" type="warning" show-icon :closable="false" style="margin-bottom:16px"
            title="部分应用需要你账号中还没有（或尚未确认）的信息"
            :description="'缺少：' + missingProfile.map(function (f) { return prefixLabels[f] || f; }).join('、') + '。'" />

  <!-- 有应用正在等待这些字段。 -->
  <el-card v-if="task.active" shadow="never" style="margin-bottom:16px">
    <template #header>
      <strong>{{ task.clientName ? task.clientName + ' 需要更多信息' : '完善你的资料' }}</strong>
    </template>
    <el-form label-width="150px" style="max-width:560px">
      <el-form-item v-if="task.fields.indexOf('nickname') !== -1" label="昵称" required>
        <el-input v-model="profile.nickname" maxlength="64" />
      </el-form-item>
      <el-form-item v-if="taskNeedsEmail" label="邮箱地址" required>
        <div style="display:flex;gap:8px;width:100%">
          <el-input v-model="taskEmail" type="email" placeholder="you@example.com" />
          <el-button :loading="busy.verify" :disabled="taskEmailVerified" @click="sendTaskVerification">
            发送确认邮件
          </el-button>
        </div>
        <div class="el-text el-text--info" style="margin:6px 0 0;font-size:12px">{{ taskEmailHint }}</div>
      </el-form-item>
      <el-form-item>
        <el-button type="primary" :loading="busy.profile" @click="finishCompletion">保存并继续</el-button>
        <el-button @click="cancelCompletion">取消</el-button>
      </el-form-item>
    </el-form>
  </el-card>

  <el-tabs v-model="tab" tab-position="left" type="border-card">

    <!-- 资料 ------------------------------------------------------------- -->
    <el-tab-pane label="资料" name="profile">
      <el-form label-width="150px" style="max-width:640px">
        <el-form-item label="用户名">
          <el-input v-model="usernameValue" :maxlength="usernameMax" />
          <div class="el-text el-text--info" style="margin:6px 0 0">
            用于密码登录，以及管理员识别你。它不会发给应用 ——
            应用拿到的是永久的 <code>sub</code>。每天最多修改 3 次。
          </div>
        </el-form-item>
        <el-form-item label="昵称" required>
          <el-input v-model="profile.nickname" maxlength="64" show-word-limit />
          <div class="el-text el-text--info" style="margin:6px 0 0">
            在 <code>profile</code> 作用域下作为 <code>preferred_username</code> 返回。
          </div>
        </el-form-item>
        <el-form-item label="头像地址">
          <el-input v-model="profile.avatar_url" placeholder="https://…" />
        </el-form-item>
        <el-form-item label="个人简介">
          <el-input v-model="profile.bio" type="textarea" :rows="3" maxlength="500" show-word-limit />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="busy.profile" @click="saveProfile">保存</el-button>
        </el-form-item>
      </el-form>
    </el-tab-pane>

    <!-- 安全 ------------------------------------------------------------ -->
    <el-tab-pane label="安全" name="security">

      <p class="el-text el-text--info">密码 —— 可选，QQ 机器人始终可用。</p>
      <el-form label-width="200px" style="max-width:560px">
        <el-form-item v-if="user.has_password && !canResetWithoutCurrent" label="当前密码">
          <el-input v-model="passwords.current" type="password" show-password />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="passwords.next" type="password" show-password />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="passwords.confirm" type="password" show-password />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="busy.password" @click="savePassword">
            {{ user.has_password ? '修改密码' : '设置密码' }}
          </el-button>
        </el-form-item>
      </el-form>

      <el-divider content-position="left">已绑定的第三方账号</el-divider>
      <p class="el-text el-text--info">
        第三方身份无法自行创建账号，所以要先绑定，才能用它登录。
      </p>
      <el-table :data="boundAccounts" style="width:100%">
        <el-table-column prop="display_name" label="提供商" min-width="180" />
        <el-table-column prop="account_email" label="账号" min-width="220" />
        <el-table-column label="" width="120" align="right">
          <template #default="{ row }">
            <el-button size="small" type="danger" plain @click="unbindExternal(row)">解除绑定</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-space wrap style="margin-top:16px">
        <el-button v-for="p in bindableProviders" :key="p.key" @click="bindExternal(p)">绑定 {{ p.name }}</el-button>
      </el-space>

      <el-divider content-position="left">登录会话</el-divider>
      <p class="el-text el-text--info" style="margin:0 0 8px">
        时间按你本机时区显示（{{ timeZone }}）。
      </p>
      <el-table :data="sessions" style="width:100%">
        <el-table-column label="设备" min-width="260">
          <template #default="{ row }">
            <div>{{ row.user_agent || '未知设备' }}</div>
            <div class="el-text el-text--info" style="margin:0">{{ row.ip }}</div>
          </template>
        </el-table-column>
        <el-table-column label="最近活动" min-width="180">
          <template #default="{ row }">{{ fmtTime(row.last_seen_at) }}</template>
        </el-table-column>
        <el-table-column label="" width="180" align="right">
          <template #default="{ row }">
            <el-tag v-if="row.current" size="small" type="success">当前设备</el-tag>
            <el-button v-else size="small" type="danger" plain @click="revokeSession(row)">退出</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-space wrap style="margin-top:16px">
        <el-button @click="logoutEverywhere">退出其他所有会话</el-button>
        <el-button type="danger" @click="globalLogout">退出所有应用</el-button>
      </el-space>

      <el-divider content-position="left">安全活动</el-divider>
      <el-table :data="securityLogs" style="width:100%">
        <el-table-column label="时间" width="190">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column prop="event_type" label="事件" min-width="220" />
        <el-table-column prop="ip" label="IP" width="150" />
      </el-table>
      <el-pagination v-if="logsPage.pages > 1" style="margin-top:12px" background
                     layout="prev, pager, next, total"
                     :current-page="logsPage.page" :page-size="logsPage.per_page"
                     :total="logsPage.total"
                     @current-change="(p) => loadSecurityLogs(p)" />
    </el-tab-pane>

    <!-- 邮箱 --------------------------------------------------------------- -->
    <el-tab-pane label="邮箱" name="email">

      <p class="el-text el-text--info">
        你本人的联系地址：应用在 <code>email</code> 作用域下收到的就是它，找回密码的邮件也发到它。
        其中恰好一个是主地址，且只有已验证的地址才能设为主地址。它与下方的邮箱（mailbox）
        互不相关 —— 同一个地址可以既是联系地址又是邮箱。
        新地址会先收到一封确认邮件，<strong>24 小时内</strong>没点链接就会被自动删除（没收到可以重发）。
      </p>
      <el-table :data="emails" style="width:100%">
        <el-table-column prop="email" label="地址" min-width="240" />
        <el-table-column label="状态" min-width="230">
          <template #default="{ row }">
            <el-tag v-if="row.is_primary" type="success" size="small">主地址</el-tag>
            <el-tag v-if="row.verified" size="small" style="margin-left:6px">已验证</el-tag>
            <el-tag v-else type="warning" size="small" style="margin-left:6px">未验证</el-tag>
            <div v-if="!row.verified" class="el-text el-text--info" style="margin:4px 0 0;font-size:12px">
              {{ emailWindow(row) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="" width="320" align="right">
          <template #default="{ row }">
            <el-button v-if="!row.verified" size="small" type="primary" plain
                       :loading="busy.resend === row.id" @click="resendEmail(row)">重发验证邮件</el-button>
            <el-button v-if="!row.is_primary && row.verified" size="small" @click="primaryEmail(row)">设为主地址</el-button>
            <el-button size="small" type="danger" plain @click="removeEmail(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-space style="margin-top:16px">
        <el-input v-model="newEmail" placeholder="you@example.com" style="width:300px" />
        <el-button type="primary" :loading="busy.email" @click="addEmail">添加地址</el-button>
      </el-space>

      <el-divider content-position="left">邮箱（mailbox）</el-divider>
      <p class="el-text el-text--info">
        邮箱属于邮件系统，由管理员分配。只有它们才能持有应用专用密码，也只有它们才能在
        应用登录邮件时被选择 —— 地址在那一页上选择，因此没有主邮箱的概念。
        它们与上面的联系地址互不相关，<strong>不需要</strong>把这里的地址加进联系地址：
        邮件客户端用 <code>mail</code> 授权拿到的 <code>mailbox</code> 声明登录，
        而联系地址会通过 <code>email</code> 声明交给每一个申请该权限的应用。
      </p>
      <el-table :data="mailboxes" style="width:100%">
        <el-table-column prop="address" label="邮箱" min-width="220" />
        <el-table-column label="应用专用密码" min-width="260">
          <template #default="{ row }">
            <span v-if="row.can_app_password" class="el-text el-text--info">可用</span>
            <span v-else class="el-text el-text--info">{{ blockerLabel(row.app_password_blocker) }}</span>
          </template>
        </el-table-column>
      </el-table>
      <p v-if="!mailboxes.length" class="el-text el-text--info">
        还没有给你分配邮箱 —— 请联系管理员。
      </p>

      <el-divider content-position="left">应用专用密码</el-divider>
      <p class="el-text el-text--info">
        每串密码只对它的「邮箱」那一列有效：邮件客户端里的<strong>用户名要填那一个邮箱地址</strong>，
        密码填这串。它不是账号密码，也不能拿去登另一个邮箱。
      </p>
      <el-table :data="appPasswords" style="width:100%">
        <el-table-column prop="label" label="标签" min-width="150" />
        <el-table-column prop="address" label="邮箱" min-width="200" />
        <el-table-column label="使用 / 过期" min-width="250">
          <template #default="{ row }">
            <div class="el-text el-text--info" style="margin:0">
              {{ row.last_used_at ? '最近使用 ' + fmtTime(row.last_used_at) : '从未使用' }}
              <span v-if="row.expires_at"> · 到期 {{ fmtTime(row.expires_at) }}</span>
              <span v-if="row.revoked"> · 已吊销</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="" width="120" align="right">
          <template #default="{ row }">
            <el-button v-if="!row.revoked" size="small" type="danger" plain @click="revokeAppPassword(row)">吊销</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-space wrap style="margin-top:16px">
        <el-select v-model="newAppPasswordForm.mailbox_id" placeholder="邮箱" style="width:220px"
                   :disabled="!eligibleMailboxes.length">
          <el-option v-for="m in eligibleMailboxes" :key="m.id" :label="m.address" :value="m.id" />
        </el-select>
        <el-input v-model="newAppPasswordForm.label" placeholder="标签" style="width:240px" />
        <el-input-number v-model="newAppPasswordForm.ttl_days" :min="0" :max="3650" controls-position="right" />
        <el-button type="primary" :disabled="!eligibleMailboxes.length" :loading="busy.appPassword" @click="createAppPassword">
          创建
        </el-button>
      </el-space>
      <div class="el-text el-text--info">填 0 表示永不过期。</div>

      <el-alert v-if="newAppPassword" type="success" :closable="true" style="margin-top:16px"
                title="请立即复制 —— 它只会显示一次" @close="newAppPassword = ''">
        <div>用户名（邮箱地址）：<strong>{{ newAppPasswordAddress }}</strong></div>
        <div>密码：<code>{{ newAppPassword }}</code></div>
      </el-alert>
    </el-tab-pane>

    <!-- 应用 -------------------------------------------------------- -->
    <el-tab-pane label="应用" name="applications">

      <el-table :data="authorizations" style="width:100%">
        <el-table-column prop="client_name" label="应用" min-width="200" />
        <el-table-column label="作用域" min-width="240">
          <template #default="{ row }">
            <el-tag v-for="s in row.scopes" :key="s" size="small" style="margin:2px 4px 2px 0">{{ s }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="" width="120" align="right">
          <template #default="{ row }">
            <el-button size="small" type="danger" plain @click="revokeAuthorization(row)">取消授权</el-button>
          </template>
        </el-table-column>
      </el-table>

      <template v-if="canDevelop">
        <el-divider content-position="left">我的应用</el-divider>
        <p class="el-text el-text--info">需要管理员审核通过后才能使用。</p>

        <el-table :data="myApps" style="width:100%">
          <el-table-column prop="name" label="名称" min-width="150" />
          <el-table-column label="状态" width="120">
            <template #default="{ row }">
              <el-tag size="small"
                      :type="row.review_status === 'approved' ? 'success' : (row.review_status === 'rejected' ? 'danger' : 'warning')">
                {{ reviewLabel(row.review_status) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="详情" min-width="330">
            <template #default="{ row }">
              <div><code>{{ row.client_id }}</code> · {{ row.type }}</div>
              <div class="el-text el-text--info" style="margin:2px 0 0">授权类型：{{ (row.grant_types || []).join(', ') }}</div>
              <div class="el-text el-text--info" style="margin:2px 0 0">响应类型：{{ (row.response_types || []).join(', ') }}</div>
              <div class="el-text el-text--info" style="margin:2px 0 0">{{ (row.redirect_uris || []).join(', ') }}</div>
              <div v-if="row.review_note" class="el-text el-text--info" style="margin:4px 0 0">审核意见：{{ row.review_note }}</div>
            </template>
          </el-table-column>
          <el-table-column label="" width="210" align="right">
            <template #default="{ row }">
              <el-button v-if="row.type === 'confidential' && row.has_secret" size="small" @click="resetSecret(row)">重置密钥</el-button>
              <el-button size="small" type="danger" plain @click="deleteApp(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>

        <el-alert v-if="newSecret" type="success" :closable="true" style="margin-top:16px"
                  title="新的客户端密钥 —— 只显示一次" :description="newSecret"
                  @close="newSecret = ''" />

        <el-form label-width="200px" style="max-width:820px;margin-top:16px">
          <el-form-item label="应用名称">
            <el-input v-model="appForm.name" maxlength="100" />
          </el-form-item>
          <el-form-item label="客户端类型">
            <el-select v-model="appForm.type" style="width:100%">
              <el-option value="confidential" label="confidential —— 服务端使用，持有密钥" />
              <el-option value="public" label="public —— 单页应用 / 原生应用，仅用 PKCE" />
            </el-select>
          </el-form-item>
          <el-form-item label="回调地址">
            <el-input v-model="appForm.redirect_uris" type="textarea" :rows="2" placeholder="每行一个" />
          </el-form-item>
          <el-form-item label="申请的作用域">
            <el-input v-model="appForm.scopes" type="textarea" :rows="3" placeholder="每行一个" />
          </el-form-item>
          <el-form-item label="授权类型">
            <el-checkbox-group v-model="appForm.grant_types">
              <el-checkbox v-for="g in assignableGrants" :key="g" :label="g" :value="g" />
            </el-checkbox-group>
            <div class="el-text el-text--info">
              除 <code>authorization_code</code> 以外的每一项都要由管理员审核。
            </div>
          </el-form-item>
          <el-form-item label="响应类型">
            <el-checkbox-group v-model="appForm.response_types">
              <el-checkbox v-for="r in assignableResponses" :key="r" :label="r" :value="r" />
            </el-checkbox-group>
          </el-form-item>
          <el-form-item label="登出回调地址">
            <el-input v-model="appForm.logout_callback_url" placeholder="可选" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :loading="busy.app" @click="createApp">提交审核</el-button>
          </el-form-item>
        </el-form>
      </template>
    </el-tab-pane>

  </el-tabs>
</div>
</script>
