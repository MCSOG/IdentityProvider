/*
 * /admin — Vue 3 + Element Plus application (no build step).
 */
/* global Vue, ElementPlus, ElementPlusIconsVue, IdP */
(function () {
  'use strict';

  const boot = IdP.bootstrap();

  const app = Vue.createApp({
    template: '#tpl-admin',

    data() {
      return {
        // The browser's own time zone: audit and login times are stored in UTC
        // and rendered for the reader (see fmtTime).
        timeZone: IdP.timeZone(),
        tab: 'overview',
        currentUsername: boot.currentUsername || '',

        stats: { user_count: 0, client_count: 0, active_tokens: 0, consent_count: 0 },

        clients: [],
        pending: [],
        providers: [],
        providerPresets: {},
        providerKeyAuto: true,
        users: [],
        usersPage: { page: 1, per_page: 25, total: 0, pages: 1 },
        mailboxes: [],
        domains: [],
        auditLogs: [],
        auditPage: { page: 1, per_page: 25, total: 0, pages: 1 },

        grantChoices: boot.grantChoices || [],
        responseChoices: boot.responseChoices || [],

        reviewNotes: {},
        assignTargets: {},

        newClient: '',
        editOpen: false,
        editForm: null,
        rotatedSecret: '',

        clientForm: {
          name: '',
          type: 'confidential',
          redirect_uris: '',
          allowed_scopes: 'openid\nbasic\nprofile\nemail\noffline_access',
          grant_types: (boot.defaultGrantTypes || ['authorization_code', 'refresh_token']).slice(),
          response_types: (boot.defaultResponseTypes || ['code']).slice(),
          require_pkce: 'inherit',
          protocol_version: 'oauth2',
          allowed_origins: '',
          logout_callback_url: ''
        },

        providerForm: {
          preset: 'custom',
          provider_key: '',
          display_name: '',
          logo_url: '',
          auth_url: '',
          token_url: '',
          userinfo_url: '',
          client_id: '',
          client_secret: '',
          scope: '',
          redirect_uri: '',
          auth_params: '',
          user_id_field: '',
          email_field: '',
          name_field: ''
        },

        mailboxForm: { address: '', name: '', owner_id: '' },

        providerEditOpen: false,
        providerEditForm: null,

        busy: { client: false, provider: false, mailbox: false }
      };
    },

    mounted() {
      this.loadStats();
      this.loadClients();
      this.loadPending();
      this.loadProviders();
      this.loadUsers();
      this.loadMailboxes();
      this.loadAudit();
    },

    methods: {
      /** 把存储的 UTC 时间按访问者本机时区渲染。 */
      fmtTime: IdP.fmtTime,
      /** 审核状态的中文文案。 */
      reviewLabel(status) {
        return { approved: '已通过', pending: '待审核', rejected: '已驳回' }[status] || status;
      },
      /** 角色的中文文案（值仍是 user / admin）。 */
      roleLabel(role) {
        return { user: '普通用户', admin: '管理员', superadmin: '管理员' }[role] || role;
      },
      /** 账号状态的中文文案。 */
      statusLabel(status) {
        return { active: '正常', disabled: '已禁用' }[status] || status;
      },
      // -- overview --------------------------------------------------------
      async loadStats() {
        const res = await IdP.get('/admin/api/stats');
        if (res.ok) this.stats = res.data || this.stats;
      },

      // -- clients ---------------------------------------------------------
      async loadClients() {
        const res = await IdP.get('/admin/api/clients');
        if (res.ok) this.clients = res.data.items || [];
      },
      async createClient() {
        this.busy.client = true;
        const res = await IdP.post('/admin/api/clients/create', {
          name: this.clientForm.name,
          type: this.clientForm.type,
          redirect_uris: this.clientForm.redirect_uris,
          allowed_scopes: this.clientForm.allowed_scopes,
          grant_types: this.clientForm.grant_types.join('\n'),
          response_types: this.clientForm.response_types.join('\n'),
          require_pkce: this.clientForm.require_pkce,
          protocol_version: this.clientForm.protocol_version,
          allowed_origins: this.clientForm.allowed_origins,
          logout_callback_url: this.clientForm.logout_callback_url
        });
        this.busy.client = false;
        if (IdP.notify(res, '客户端已创建。')) {
          this.newClient = res.data.client_id + (res.data.client_secret ? ' | secret: ' + res.data.client_secret : '');
          this.clientForm.name = '';
          this.clientForm.redirect_uris = '';
          this.clientForm.allowed_origins = '';
          this.loadClients();
          this.loadStats();
        }
      },

      // -- edit an existing client ------------------------------------------
      openClientEdit(row) {
        this.rotatedSecret = '';
        this.editForm = {
          id: row.id,
          client_id: row.client_id,
          type: row.type,
          name: row.name,
          redirect_uris: (row.redirect_uris || []).join('\n'),
          allowed_scopes: (row.allowed_scopes || []).join('\n'),
          grant_types: (row.grant_types || []).slice(),
          response_types: (row.response_types || []).slice(),
          require_pkce: row.require_pkce === null ? 'inherit' : (row.require_pkce ? 'required' : 'never'),
          protocol_version: row.protocol_version || 'oauth2',
          allowed_origins: (row.allowed_origins || []).join('\n'),
          logout_callback_url: row.logout_callback_url || ''
        };
        this.editOpen = true;
      },
      async saveClientEdit() {
        if (!this.editForm) return;
        this.busy.client = true;
        const res = await IdP.post('/admin/api/clients/update', {
          id: this.editForm.id,
          name: this.editForm.name,
          redirect_uris: this.editForm.redirect_uris,
          allowed_scopes: this.editForm.allowed_scopes,
          grant_types: this.editForm.grant_types.join('\n'),
          response_types: this.editForm.response_types.join('\n'),
          require_pkce: this.editForm.require_pkce,
          protocol_version: this.editForm.protocol_version,
          allowed_origins: this.editForm.allowed_origins,
          logout_callback_url: this.editForm.logout_callback_url
        });
        this.busy.client = false;
        if (IdP.notify(res, '客户端已更新。')) {
          this.editOpen = false;
          this.loadClients();
        }
      },
      async rotateClientSecret() {
        if (!this.editForm) return;
        const ok = await IdP.confirmAction(
          '为 ' + this.editForm.client_id + ' 生成新密钥？当前密钥将立即失效。',
          '轮换密钥'
        );
        if (!ok) return;
        const res = await IdP.post('/admin/api/clients/update', { id: this.editForm.id, rotate_secret: '1' });
        if (IdP.notify(res, '客户端密钥已轮换。')) {
          this.rotatedSecret = res.data.client_secret || '';
          this.editOpen = false;
          this.loadClients();
        }
      },
      async toggleApproved(row, value) {
        const res = await IdP.post('/admin/api/clients/update', { id: row.id, approved: value ? '1' : '0' });
        IdP.notify(res);
        this.loadClients();
      },
      async updateClient(row, fields) {
        const res = await IdP.post('/admin/api/clients/update', Object.assign({ id: row.id }, fields));
        IdP.notify(res, '客户端已更新。');
        // Reload either way: on failure the select has to snap back to the
        // value the server still holds.
        this.loadClients();
      },
      async deleteClient(row) {
        const ok = await IdP.confirmAction('确定删除客户端 ' + row.name + ' 吗？', '删除客户端');
        if (!ok) return;
        const res = await IdP.post('/admin/api/clients/delete', { client_id: row.client_id });
        if (IdP.notify(res, '客户端已删除。')) {
          this.loadClients();
          this.loadStats();
        }
      },

      // -- review queue -----------------------------------------------------
      async loadPending() {
        const res = await IdP.get('/admin/api/apps/pending');
        if (res.ok) this.pending = res.data.items || [];
      },
      async review(row, action) {
        const res = await IdP.post('/admin/api/apps/review', {
          id: row.id,,
          config_hash: row.config_hash || ''
        });
        if (IdP.notify(res, action === 'approve' ? '应用已通过审核。' : '应用已驳回。')) {
          this.reviewNotes[row.id] = '';
          this.loadPending();
          this.loadClients();
          this.loadStats();
        }
      },

      // -- providers --------------------------------------------------------
      async loadProviders() {
        const res = await IdP.get('/admin/api/providers');
        if (res.ok) {
          this.providers = res.data.items || [];
          this.providerPresets = res.data.presets || {};
        }
      },
      applyPreset(key) {
        const preset = this.providerPresets[key];
        if (!preset) {
          if (this.providerKeyAuto) {
            this.providerForm.provider_key = '';
          }
          return;
        }
        Object.keys(preset).forEach((field) => { this.providerForm[field] = preset[field]; });
        // A preset that needs no extra authorize parameters must clear the ones
        // the previously selected preset filled in.
        if (!preset.auth_params) this.providerForm.auth_params = '';
        if (!this.providerForm.provider_key || this.providerKeyAuto) {
          this.providerForm.provider_key = key;
          this.providerKeyAuto = true;
        }
        if (!preset.auth_params) this.providerForm.auth_params = '';
        if (!this.providerForm.provider_key) this.providerForm.provider_key = key;
      },
      async createProvider() {
        this.busy.provider = true;
        const res = await IdP.post('/admin/api/providers/create', this.providerForm);
        this.busy.provider = false;
        if (IdP.notify(res, '提供商已保存。')) {
          this.providerForm.client_secret = '';
          this.loadProviders();
        }
      },
      async toggleProvider(row, value) {
        const res = await IdP.post('/admin/api/providers/update', { id: row.id, enabled: value ? '1' : '0' });
        IdP.notify(res);
        this.loadProviders();
      },
      // -- edit an existing provider ---------------------------------------
      openProviderEdit(row) {
        this.providerEditForm = {
          id: row.id,
          provider_key: row.provider_key,
          display_name: row.display_name || '',
          logo_url: row.logo_url || '',
      closeProviderEdit() {
        if (this.providerEditForm) {
          this.providerEditForm.client_secret = '';
        }
        this.providerEditOpen = false;
      },
      async saveProviderEdit() {
        if (!this.providerEditForm) return;
        const f = this.providerEditForm;
        this.busy.provider = true;
        const res = await IdP.post('/admin/api/providers/update', {
          id: f.id,
          display_name: f.display_name,
          logo_url: f.logo_url,
          auth_url: f.auth_url,
          token_url: f.token_url,
          userinfo_url: f.userinfo_url,
          client_id: f.client_id,
          client_secret: f.client_secret,
          scope: f.scope,
          redirect_uri: f.redirect_uri,
          auth_params: f.auth_params,
          user_id_field: f.user_id_field,
          email_field: f.email_field,
          name_field: f.name_field
        });
        this.busy.provider = false;
        // 密钥字段从不预填，所以空值不能被当成“清除密钥”。
        if (IdP.notify(res, '提供商已更新。')) {
          this.providerEditForm.client_secret = '';
          token_url: f.token_url,
          userinfo_url: f.userinfo_url,
          client_id: f.client_id,
          client_secret: f.client_secret,
          scope: f.scope,
          redirect_uri: f.redirect_uri,
          auth_params: f.auth_params,
          user_id_field: f.user_id_field,
          email_field: f.email_field,
          name_field: f.name_field
        });
        this.busy.provider = false;
        // 密钥字段从不预填，所以空值不能被当成“清除密钥”。
        if (IdP.notify(res, '提供商已更新。')) {
          this.providerEditOpen = false;
          this.loadProviders();
        }
      },
      async deleteProvider(row) {
        const ok = await IdP.confirmAction('确定删除提供商 ' + row.display_name + ' 吗？', '删除提供商');
        if (!ok) return;
        const res = await IdP.post('/admin/api/providers/delete', { id: row.id });
        if (IdP.notify(res, '提供商已删除。')) this.loadProviders();
      },

      // -- users ------------------------------------------------------------
      async loadUsers(page) {
        if (page) this.usersPage.page = page;
        const res = await IdP.get('/admin/api/users?page=' + this.usersPage.page + '&per_page=' + this.usersPage.per_page);
        if (!res.ok) return;
        this.users = res.data.items || [];
        this.usersPage = {
          page: res.data.page || 1,
          per_page: res.data.per_page || 25,
          total: res.data.total || 0,
          pages: res.data.pages || 1
        };
      },
      mayManageUser(row) {
        return !!row.username && row.username !== this.currentUsername;
      },
      async updateUser(row, fields) {
        const res = await IdP.post('/admin/api/users/update', Object.assign({ id: row.id }, fields));
        IdP.notify(res, '用户已更新。');
        // 无论成功与否都重新加载：失败时下拉框需要回到服务端仍然持有的值。
        this.loadUsers();
      },

      // -- mail --------------------------------------------------------------
      async loadMailboxes() {
        const res = await IdP.get('/admin/api/mailboxes');
        if (!res.ok) return;
        this.mailboxes = res.data.items || [];
        this.domains = res.data.domains || [];
      },
      async createMailbox() {
        // A mailbox always belongs to an account, so the owner is not optional.
        if (!this.mailboxForm.address || !String(this.mailboxForm.owner_id || '').trim()) {
          IdP.notify({ ok: false, data: { error: 'missing_owner' } });
          return;
        }
        this.busy.mailbox = true;
        const res = await IdP.post('/admin/api/mailboxes/create', this.mailboxForm);
        this.busy.mailbox = false;
        if (IdP.notify(res, '邮箱已创建。')) {
          this.mailboxForm = { address: '', name: '', owner_id: '' };
          this.loadMailboxes();
        }
      },
      async assignMailbox(row, ownerId) {
        if (!ownerId) return;
        const res = await IdP.post('/admin/api/mailboxes/assign', { id: row.id, owner_id: ownerId });
        if (IdP.notify(res, row.owner_id ? '邮箱已重新分配。' : '邮箱已分配。')) {
          this.assignTargets[row.id] = '';
          this.loadMailboxes();
        }
      },
      async deleteMailbox(row) {
        const ok = await IdP.confirmAction('确定删除 ' + row.address + ' 及其应用专用密码吗？', '删除邮箱');
        if (!ok) return;
        const res = await IdP.post('/admin/api/mailboxes/delete', { id: row.id });
        if (IdP.notify(res, '邮箱已删除。')) this.loadMailboxes();
      },
      async toggleDomainAppPasswords(row) {
        const res = await IdP.post('/admin/api/mail-domains/app-passwords', {
          domain: row.domain,
          allow: row.allow_app_password ? '0' : '1'
        });
        if (IdP.notify(res, '域名已更新。')) this.loadMailboxes();
      },

      // -- audit -------------------------------------------------------------
      async loadAudit(page) {
        if (page) this.auditPage.page = page;
        const res = await IdP.get('/admin/api/audit?page=' + this.auditPage.page + '&per_page=' + this.auditPage.per_page);
        if (!res.ok) return;
        this.auditLogs = res.data.items || [];
        this.auditPage = {
          page: res.data.page || 1,
          per_page: res.data.per_page || 25,
          total: res.data.total || 0,
          pages: res.data.pages || 1
        };
      }
    }
  });

  app.use(ElementPlus, { locale: IdP.elementLocale });
  IdP.registerIcons(app, ElementPlusIconsVue);
  app.mount('#admin-app');
})();
