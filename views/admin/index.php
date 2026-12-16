<?php

use Mcsog\Idp\Support\View;

/**
 * The admin console: one page, five vertical tabs.
 *
 * @var string|null $pageScript
 * @var bool|null $centered
 * @var string $currentUsername
 * @var list<array{key:string,label:string,hint:string}> $grantChoices
 * @var list<array{key:string,label:string,hint:string}> $responseChoices
 * @var list<string> $defaultGrantTypes
 * @var list<string> $defaultResponseTypes
 */

$bootstrap = [
    'currentUsername' => $currentUsername,
    'grantChoices' => $grantChoices,
    'responseChoices' => $responseChoices,
    'defaultGrantTypes' => $defaultGrantTypes,
    'defaultResponseTypes' => $defaultResponseTypes,
];
?>
<div id="admin-app"></div>

<?= View::data($bootstrap) ?>

<script type="text/x-template" id="tpl-admin">
<div>
  <el-tabs v-model="tab" tab-position="left" type="border-card">

    <!-- Overview = totals + the audit log ---------------------------------- -->
    <el-tab-pane label="概览" name="overview">
      <el-descriptions :column="4" border>
        <el-descriptions-item label="用户">{{ stats.user_count }}</el-descriptions-item>
        <el-descriptions-item label="客户端">{{ stats.client_count }}</el-descriptions-item>
        <el-descriptions-item label="有效令牌">{{ stats.active_tokens }}</el-descriptions-item>
        <el-descriptions-item label="授权记录">{{ stats.consent_count }}</el-descriptions-item>
      </el-descriptions>

      <el-divider content-position="left">审计日志</el-divider>
      <p class="el-text el-text--info" style="margin:0 0 8px">
        时间按你本机时区显示（{{ timeZone }}）；存储始终是 UTC。
      </p>
      <el-table :data="auditLogs" style="width:100%" max-height="520">
        <el-table-column label="时间" width="190">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column prop="event_type" label="事件" min-width="200" />
        <el-table-column prop="actor" label="操作者" width="130" />
        <el-table-column label="客户端" min-width="180">
          <template #default="{ row }"><code>{{ row.client_id }}</code></template>
        </el-table-column>
        <el-table-column prop="ip" label="IP" width="140" />
      </el-table>
      <el-pagination v-if="auditPage.pages > 1" style="margin-top:12px" background
                     layout="prev, pager, next, total"
                     :current-page="auditPage.page" :page-size="auditPage.per_page"
                     :total="auditPage.total"
                     @current-change="(p) => loadAudit(p)" />
    </el-tab-pane>

    <!-- Applications = create + pending + all ------------------------------ -->
    <el-tab-pane name="applications">
      <template #label>
        <span>应用 <el-badge v-if="pending.length" :value="pending.length" /></span>
      </template>

      <el-form label-width="190px" style="max-width:860px">
        <el-form-item label="名称">
          <el-input v-model="clientForm.name" placeholder="CTFd" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="clientForm.type" style="width:100%">
            <el-option value="confidential" label="confidential —— 服务端使用，持有密钥" />
            <el-option value="public" label="public —— 单页应用 / 原生应用，仅用 PKCE" />
          </el-select>
        </el-form-item>
        <el-form-item label="回调地址">
          <el-input v-model="clientForm.redirect_uris" type="textarea" :rows="2" placeholder="每行一个" />
        </el-form-item>
        <el-form-item label="允许的作用域">
          <el-input v-model="clientForm.allowed_scopes" type="textarea" :rows="5" placeholder="每行一个" />
        </el-form-item>
        <el-form-item label="授权类型">
          <el-checkbox-group v-model="clientForm.grant_types">
            <el-checkbox v-for="g in grantChoices" :key="g.key" :label="g.key" :value="g.key">
              {{ g.key }} —— {{ g.hint }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="响应类型">
          <el-checkbox-group v-model="clientForm.response_types">
            <el-checkbox v-for="r in responseChoices" :key="r.key" :label="r.key" :value="r.key">
              {{ r.key }} —— {{ r.hint }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="协议版本">
          <el-select v-model="clientForm.protocol_version" style="width:100%">
            <el-option value="oauth2" label="OAuth 2.0 —— RFC 6749，完整实现（全部响应类型与授权类型）" />
            <el-option value="oauth21" label="OAuth 2.1 —— RFC 9700，仅授权码 + 强制 PKCE" />
          </el-select>
          <div class="el-text el-text--info" style="margin-top:4px">
            两个版本共用同一套端点。OAuth 2.1 还会拒绝隐式/混合响应类型以及
            password / client_credentials 授权类型。
          </div>
        </el-form-item>
        <el-form-item label="PKCE">
          <el-select v-model="clientForm.require_pkce" style="width:100%">
            <el-option value="inherit" label="继承服务端默认" />
            <el-option value="required" label="始终要求" />
            <el-option value="never" label="不要求 —— 仅限机密客户端" />
          </el-select>
          <div class="el-text el-text--info" style="margin-top:4px">
            公开客户端与 OAuth 2.1 客户端始终需要 PKCE，所以这里只能对 OAuth 2.0 命名空间下
            的机密客户端放宽规则。
          </div>
        </el-form-item>
        <el-form-item label="登出回调地址">
          <el-input v-model="clientForm.logout_callback_url" placeholder="可选" />
        </el-form-item>
        <el-form-item label="浏览器来源（CORS）">
          <el-input v-model="clientForm.allowed_origins" type="textarea" :rows="2"
                    placeholder="https://app.example.com —— 每行一个" />
          <div class="el-text el-text--info" style="margin-top:4px">
            前端跑在其他来源的浏览器里时需要填：它决定了该前端能否调用
            <code>/oauth/token</code> 与 <code>/oauth/userinfo</code>。服务端客户端留空。
            只填 scheme + host + 可选端口。
          </div>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="busy.client" @click="createClient">创建客户端</el-button>
        </el-form-item>
      </el-form>
      <el-alert v-if="newClient" type="success" :closable="true" title="客户端已创建" :description="newClient"
                @close="newClient = ''" />
      <el-divider content-position="left">待审核</el-divider>
      <el-table :data="pending" style="width:100%">
        <el-table-column prop="name" label="名称" min-width="140" />
        <el-table-column label="申请人" min-width="180">
          <template #default="{ row }">
            <div>{{ row.owner_username || row.owner_id }}</div>
            <div class="el-text el-text--info" style="margin:0">{{ row.owner_email }}</div>
          </template>
        </el-table-column>
        <el-table-column prop="type" label="类型" width="120" />
        <el-table-column label="申请内容" min-width="330">
          <template #default="{ row }">
            <div>{{ (row.redirect_uris || []).join(', ') }}</div>
            <div class="el-text el-text--info" style="margin:4px 0 0">作用域：{{ (row.scopes || []).join(', ') }}</div>
            <div class="el-text el-text--info" style="margin:2px 0 0">授权类型：{{ (row.grant_types || []).join(', ') }}</div>
            <div class="el-text el-text--info" style="margin:2px 0 0">响应类型：{{ (row.response_types || []).join(', ') }}</div>
          </template>
        </el-table-column>
        <el-table-column label="审核" width="260">
          <template #default="{ row }">
            <el-input v-model="reviewNotes[row.id]" placeholder="原因（可选）" size="small" />
            <el-space style="margin-top:8px">
              <el-button size="small" type="primary" @click="review(row, 'approve')">通过</el-button>
              <el-button size="small" type="danger" plain @click="review(row, 'reject')">驳回</el-button>
            </el-space>
          </template>
        </el-table-column>
      </el-table>

      <el-divider content-position="left">全部客户端</el-divider>
      <el-table :data="clients" style="width:100%">
        <el-table-column prop="name" label="名称" min-width="140" />
        <el-table-column label="Client ID" min-width="200">
          <template #default="{ row }"><code>{{ row.client_id }}</code></template>
        </el-table-column>
        <el-table-column prop="type" label="类型" width="120" />
        <el-table-column label="协议" width="150">
          <template #default="{ row }">
            <el-select v-if="row.type" :model-value="row.protocol_version" size="small"
                       @change="(v) => updateClient(row, { protocol_version: v })">
              <el-option value="oauth2" label="OAuth 2.0" />
              <el-option value="oauth21" label="OAuth 2.1" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="授权配置" min-width="320">
          <template #default="{ row }">
            <div class="el-text el-text--info" style="margin:0">授权类型：{{ (row.grant_types || []).join(', ') }}</div>
            <div class="el-text el-text--info" style="margin:0">响应类型：{{ (row.response_types || []).join(', ') }}</div>
            <div class="el-text el-text--info" style="margin:0">PKCE：{{ row.require_pkce === null ? '继承默认' : (row.require_pkce ? '始终要求' : '不要求') }}</div>
            <div style="margin-top:4px">{{ (row.redirect_uris || []).join(', ') }}</div>
          </template>
        </el-table-column>
        <el-table-column label="审核" width="110">
          <template #default="{ row }">
            <el-tag size="small"
                    :type="row.review_status === 'approved' ? 'success' : (row.review_status === 'rejected' ? 'danger' : 'warning')">
              {{ reviewLabel(row.review_status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="已启用" width="100">
          <template #default="{ row }">
            <el-switch :model-value="row.approved" @change="(v) => toggleApproved(row, v)" />
          </template>
        </el-table-column>
        <el-table-column label="" width="170" align="right">
          <template #default="{ row }">
            <el-space>
              <el-button size="small" @click="openClientEdit(row)">编辑</el-button>
              <el-button size="small" type="danger" plain @click="deleteClient(row)">删除</el-button>
            </el-space>
          </template>
        </el-table-column>
      </el-table>

      <!-- Edit an existing client: everything except its type (which is fixed at
           creation, because it decides the trust model). -->
      <el-dialog v-model="editOpen" title="编辑客户端" width="760px">
        <el-form v-if="editForm" label-width="190px">
          <el-form-item label="Client ID">
            <code>{{ editForm.client_id }}</code>
          </el-form-item>
          <el-form-item label="类型">
            <el-tag size="small" :type="editForm.type === 'confidential' ? 'warning' : 'info'">
              {{ editForm.type }}
            </el-tag>
            <span class="el-text el-text--info" style="margin-left:8px">
              创建后不可更改 —— 它决定是否需要密钥
            </span>
          </el-form-item>
          <el-form-item label="名称">
            <el-input v-model="editForm.name" />
          </el-form-item>
          <el-form-item label="回调地址">
            <el-input v-model="editForm.redirect_uris" type="textarea" :rows="2" placeholder="每行一个" />
          </el-form-item>
          <el-form-item label="允许的作用域">
            <el-input v-model="editForm.allowed_scopes" type="textarea" :rows="4" placeholder="每行一个" />
          </el-form-item>
          <el-form-item label="授权类型">
            <el-checkbox-group v-model="editForm.grant_types">
              <el-checkbox v-for="g in grantChoices" :key="g.key" :label="g.key" :value="g.key">
                {{ g.key }} —— {{ g.hint }}
              </el-checkbox>
            </el-checkbox-group>
          </el-form-item>
          <el-form-item label="响应类型">
            <el-checkbox-group v-model="editForm.response_types">
              <el-checkbox v-for="r in responseChoices" :key="r.key" :label="r.key" :value="r.key">
                {{ r.key }} —— {{ r.hint }}
              </el-checkbox>
            </el-checkbox-group>
          </el-form-item>
          <el-form-item label="协议版本">
            <el-select v-model="editForm.protocol_version" style="width:100%">
              <el-option value="oauth2" label="OAuth 2.0 —— RFC 6749，完整实现" />
              <el-option value="oauth21" label="OAuth 2.1 —— RFC 9700，仅授权码 + 强制 PKCE" />
            </el-select>
          </el-form-item>
          <el-form-item label="PKCE">
            <el-select v-model="editForm.require_pkce" style="width:100%">
              <el-option value="inherit" label="继承服务端默认" />
              <el-option value="required" label="始终要求" />
              <el-option value="never" label="不要求 —— 仅限机密客户端" />
            </el-select>
          </el-form-item>
          <el-form-item label="登出回调地址">
            <el-input v-model="editForm.logout_callback_url" placeholder="可选" />
          </el-form-item>
          <el-form-item label="浏览器来源（CORS）">
            <el-input v-model="editForm.allowed_origins" type="textarea" :rows="2"
                      placeholder="https://app.example.com —— 每行一个" />
          </el-form-item>
        </el-form>
        <template #footer>
          <el-space>
            <el-button @click="editOpen = false">取消</el-button>
            <el-button v-if="editForm && editForm.type === 'confidential'" type="warning" plain
                       @click="rotateClientSecret">轮换密钥</el-button>
            <el-button type="primary" :loading="busy.client" @click="saveClientEdit">保存</el-button>
          </el-space>
        </template>
      </el-dialog>

      <el-alert v-if="rotatedSecret" type="success" :closable="true" style="margin-top:16px"
                title="新的客户端密钥 —— 只显示一次" :description="rotatedSecret"
                @close="rotatedSecret = ''" />
    </el-tab-pane>

    <!-- 用户 --------------------------------------------------------------- -->
    <el-tab-pane label="用户" name="users">
      <el-table :data="users" style="width:100%">
        <el-table-column prop="id" label="ID" width="80" />
        <el-table-column prop="username" label="用户名" min-width="160" />
        <el-table-column prop="email" label="邮箱" min-width="200" />
        <el-table-column prop="qq_id" label="QQ" width="140" />
        <el-table-column label="角色" width="140">
          <template #default="{ row }">
            <el-select v-if="mayManageUser(row)" :model-value="row.role" size="small" @change="(v) => updateUser(row, { role: v })">
              <el-option value="user" label="普通用户" />
              <el-option value="admin" label="管理员" />
            </el-select>
            <el-tag v-else size="small">{{ roleLabel(row.role) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="150">
          <template #default="{ row }">
            <el-select v-if="mayManageUser(row)" :model-value="row.status" size="small" @change="(v) => updateUser(row, { status: v })">
              <el-option value="active" label="正常" />
              <el-option value="disabled" label="已禁用" />
            </el-select>
            <el-tag v-else size="small">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="最近登录" min-width="180">
          <template #default="{ row }">{{ fmtTime(row.last_login_at) }}</template>
        </el-table-column>
      </el-table>
      <el-pagination v-if="usersPage.pages > 1" style="margin-top:12px" background
                     layout="prev, pager, next, total"
                     :current-page="usersPage.page" :page-size="usersPage.per_page"
                     :total="usersPage.total"
                     @current-change="(p) => loadUsers(p)" />
      <p class="el-text el-text--info">
        你不能修改自己的账号，最后一名管理员也无法被移除。
      </p>
    </el-tab-pane>

    <!-- 登录提供商 --------------------------------------------------- -->
    <el-tab-pane label="登录提供商" name="providers">
      <el-table :data="providers" style="width:100%">
        <el-table-column prop="display_name" label="名称" min-width="140" />
        <el-table-column label="按钮" width="80">
          <template #default="{ row }">
            <el-avatar v-if="row.logo_url" :src="row.logo_url" :size="28" shape="square"
                       :alt="row.display_name" />
            <span v-else class="el-text el-text--info">—</span>
          </template>
        </el-table-column>
        <el-table-column prop="provider_key" label="标识" width="120" />
        <el-table-column prop="client_id" label="Client ID" min-width="180" />
        <el-table-column prop="scope" label="作用域" min-width="140" />
        <el-table-column label="密钥" width="140">
          <template #default="{ row }">
            <el-tag v-if="!row.secret_ok" type="danger" size="small">密钥无法解密</el-tag>
            <span v-else-if="row.has_secret" class="el-text el-text--info">已保存</span>
            <span v-else class="el-text el-text--info">无</span>
          </template>
        </el-table-column>
        <el-table-column label="回调地址" min-width="260">
          <template #default="{ row }"><code>{{ row.redirect_uri }}</code></template>
        </el-table-column>
        <el-table-column label="已启用" width="100">
          <template #default="{ row }">
            <el-switch :model-value="row.enabled" @change="(v) => toggleProvider(row, v)" />
          </template>
        </el-table-column>
        <el-table-column label="" width="170" align="right">
          <template #default="{ row }">
            <el-space>
              <el-button size="small" @click="openProviderEdit(row)">编辑</el-button>
              <el-button size="small" type="danger" plain @click="deleteProvider(row)">删除</el-button>
            </el-space>
          </template>
        </el-table-column>
      </el-table>

      <el-divider content-position="left">添加提供商</el-divider>
      <el-form label-width="210px" style="max-width:820px">
        <el-form-item label="预设">
          <el-select v-model="providerForm.preset" style="width:100%" @change="applyPreset">
            <el-option value="custom" label="自定义" />
            <el-option value="github" label="GitHub" />
            <el-option value="google" label="Google" />
            <el-option value="microsoft" label="Microsoft" />
            <el-option value="qq" label="QQ 互联" />
          </el-select>
        </el-form-item>
        <el-form-item label="提供商标识">
          <el-input v-model="providerForm.provider_key" placeholder="github" @input="providerKeyAuto = false" />
        </el-form-item>
        <el-form-item label="显示名称">
          <el-input v-model="providerForm.display_name" placeholder="GitHub" />
        </el-form-item>
        <el-form-item label="登录按钮图片">
          <el-input v-model="providerForm.logo_url"
                    placeholder="/assets/icons/qq_login.png 或 https://…（选填）" />
        </el-form-item>
        <el-form-item label="授权地址">
          <el-input v-model="providerForm.auth_url" />
        </el-form-item>
        <el-form-item label="令牌地址">
          <el-input v-model="providerForm.token_url" />
        </el-form-item>
        <el-form-item label="用户信息地址">
          <el-input v-model="providerForm.userinfo_url" />
        </el-form-item>
        <el-form-item label="Client ID">
          <el-input v-model="providerForm.client_id" />
        </el-form-item>
        <el-form-item label="Client secret">
          <el-input v-model="providerForm.client_secret" type="password" show-password />
        </el-form-item>
        <el-form-item label="作用域">
          <el-input v-model="providerForm.scope" />
        </el-form-item>
        <el-form-item label="回调地址">
          <el-input v-model="providerForm.redirect_uri" placeholder="可选" />
        </el-form-item>
        <el-form-item label="额外授权参数">
          <el-input v-model="providerForm.auth_params" type="textarea" :rows="2" placeholder='JSON 对象，可选 —— 例如 {"access_type":"offline"}' />
        </el-form-item>
        <el-form-item label="用户标识字段">
          <el-input v-model="providerForm.user_id_field" placeholder="sub" />
        </el-form-item>
        <el-form-item label="邮箱字段">
          <el-input v-model="providerForm.email_field" placeholder="email" />
        </el-form-item>
        <el-form-item label="名称字段">
          <el-input v-model="providerForm.name_field" placeholder="name" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="busy.provider" @click="createProvider">保存提供商</el-button>
        </el-form-item>
      </el-form>

      <!-- Edit an existing provider. The key is fixed (linked accounts reference
           it) and the secret is replaced only when a new one is typed. -->
      <el-dialog v-model="providerEditOpen" title="编辑登录提供商" width="760px" @close="closeProviderEdit">
        <el-form v-if="providerEditForm" label-width="210px">
          <el-form-item label="提供商标识">
            <code>{{ providerEditForm.provider_key }}</code>
            <span class="el-text el-text--info" style="margin-left:8px">
              不可更改 —— 已绑定的账号引用它
            </span>
          </el-form-item>
          <el-form-item label="显示名称">
            <el-input v-model="providerEditForm.display_name" />
          </el-form-item>
          <el-form-item label="登录按钮图片">
            <el-input v-model="providerEditForm.logo_url"
                      placeholder="留空 = 文字按钮，例如 /assets/icons/qq_login.png" />
          </el-form-item>
          <el-form-item label="授权地址">
            <el-input v-model="providerEditForm.auth_url" />
          </el-form-item>
          <el-form-item label="令牌地址">
            <el-input v-model="providerEditForm.token_url" />
          </el-form-item>
          <el-form-item label="用户信息地址">
            <el-input v-model="providerEditForm.userinfo_url" />
          </el-form-item>
          <el-form-item label="Client ID">
            <el-input v-model="providerEditForm.client_id" />
          </el-form-item>
          <el-form-item label="Client secret">
            <el-input v-model="providerEditForm.client_secret" type="password" show-password
                      placeholder="留空则保留当前密钥" />
          </el-form-item>
          <el-form-item label="作用域">
            <el-input v-model="providerEditForm.scope" />
          </el-form-item>
          <el-form-item label="回调地址">
            <el-input v-model="providerEditForm.redirect_uri" placeholder="留空 = 使用本站回调地址" />
          </el-form-item>
          <el-form-item label="额外授权参数">
            <el-input v-model="providerEditForm.auth_params" type="textarea" :rows="2"
                      placeholder='JSON 对象，可选 —— 例如 {"access_type":"offline"}' />
          </el-form-item>
          <el-form-item label="用户标识字段">
            <el-input v-model="providerEditForm.user_id_field" placeholder="sub" />
          </el-form-item>
          <el-form-item label="邮箱字段">
            <el-input v-model="providerEditForm.email_field" placeholder="email" />
          </el-form-item>
          <el-form-item label="名称字段">
            <el-input v-model="providerEditForm.name_field" placeholder="name" />
          </el-form-item>
        </el-form>
        <template #footer>
          <el-space>
            <el-button @click="closeProviderEdit">取消</el-button>
            <el-button type="primary" :loading="busy.provider" @click="saveProviderEdit">保存</el-button>
          </el-space>
        </template>
      </el-dialog>
    </el-tab-pane>

    <!-- 邮件 ---------------------------------------------------------------- -->
    <el-tab-pane label="邮件" name="mail">
      <p class="el-text el-text--info">
        邮件系统清单。每个邮箱都归属于某个账号 —— 没有归属的邮箱既不能持有应用专用密码，
        也无法登录。应用专用密码还要求下方域名开关已打开；只有已分配的邮箱会在应用登录邮件时
        被提供。
      </p>
      <el-table :data="mailboxes" style="width:100%">
        <el-table-column prop="address" label="地址" min-width="220" />
        <el-table-column prop="domain" label="域名" min-width="160" />
        <el-table-column label="归属账号" min-width="170">
          <template #default="{ row }">
            <span v-if="row.owner_id">{{ row.owner_username || row.owner_id }}</span>
            <el-tag v-else size="small" type="warning">无归属</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="应用专用密码" width="160">
          <template #default="{ row }">
            {{ row.app_passwords }}
            <span v-if="!row.allow_app_password" class="el-text el-text--info">（域名已关闭）</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="300" align="right">
          <template #default="{ row }">
            <el-space>
              <el-input v-model="assignTargets[row.id]" size="small" placeholder="用户 ID" style="width:110px" />
              <el-button size="small" :disabled="!assignTargets[row.id]"
                         @click="assignMailbox(row, assignTargets[row.id])">
                {{ row.owner_id ? '重新分配' : '分配' }}
              </el-button>
              <el-button size="small" type="danger" plain @click="deleteMailbox(row)">删除</el-button>
            </el-space>
          </template>
        </el-table-column>
      </el-table>

      <el-divider content-position="left">新建邮箱</el-divider>
      <p class="el-text el-text--info">
        必须指定归属账号：分配是邮箱主人使用应用专用密码、并用它登录邮件的前提。
      </p>
      <el-form label-width="200px" style="max-width:640px">
        <el-form-item label="邮箱地址" required>
          <el-input v-model="mailboxForm.address" placeholder="alice@mcsog.top" />
        </el-form-item>
        <el-form-item label="显示名称">
          <el-input v-model="mailboxForm.name" />
        </el-form-item>
        <el-form-item label="归属账号（用户 ID）" required>
          <el-input v-model="mailboxForm.owner_id" placeholder="该邮箱所属的账号" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="busy.mailbox" @click="createMailbox">创建邮箱</el-button>
        </el-form-item>
      </el-form>

      <el-divider content-position="left">域名</el-divider>
      <p class="el-text el-text--info">只有打开此开关的域名才能使用应用专用密码。</p>
      <el-table :data="domains" style="width:100%">
        <el-table-column prop="domain" label="域名" min-width="220" />
        <el-table-column label="应用专用密码" width="160">
          <template #default="{ row }">{{ row.allow_app_password ? '已开启' : '已关闭' }}</template>
        </el-table-column>
        <el-table-column label="" width="150" align="right">
          <template #default="{ row }">
            <el-button size="small" @click="toggleDomainAppPasswords(row)">
              {{ row.allow_app_password ? '关闭' : '开启' }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-tab-pane>

  </el-tabs>
</div>
</script>
