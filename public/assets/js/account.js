/*
 * /account — Vue 3 + Element Plus application (no build step).
 *
 * Talks to the existing JSON endpoints under /account/api/*; the PHP view only
 * provides the markup (as an x-template) and the bootstrap data.
 */
/* global Vue, ElementPlus, ElementPlusIconsVue, IdP */
(function () {
  'use strict';

  const boot = IdP.bootstrap();

  const app = Vue.createApp({
    template: '#tpl-account',

    data() {
      return {
        // The browser's own time zone: every timestamp is stored in UTC and
        // rendered for the reader (see fmtTime).
        timeZone: IdP.timeZone(),
        user: boot.user || {},
        profile: Object.assign({}, boot.profile || {}),
        canDevelop: !!boot.canDevelop,
        focusPassword: !!boot.focusPassword,
        canResetWithoutCurrent: !!boot.canResetWithoutCurrent,
        missingProfile: boot.missingProfile || [],
        prefixLabels: boot.prefixLabels || {},
        usernameMax: boot.usernameMax || 32,

        // Lazy completion: an application asked for scopes that need data this
        // account does not have yet, so the banner is shown above the tabs.
        task: boot.task || { active: false, fields: [], labels: {}, return: '', clientName: '' },
        taskEmail: '',

        tab: 'profile',

        usernameValue: (boot.user || {}).username || '',

        newEmail: '',
        newAppPassword: '',
        newAppPasswordAddress: '',
        newAppPasswordForm: { mailbox_id: null, label: '', ttl_days: 0 },
        newSecret: '',

        passwords: { current: '', next: '', confirm: '' },

        emails: [],
        mailboxes: [],
        appPasswords: [],
        sessions: [],
        authorizations: [],
        boundAccounts: [],
        availableProviders: [],
        myApps: [],
        securityLogs: [],
        logsPage: { page: 1, per_page: 25, total: 0, pages: 1 },

        assignableGrants: [],
        assignableResponses: [],
        appFormSeeded: false,

        appForm: {
          name: '',
          type: 'confidential',
          redirect_uris: '',
          scopes: 'openid\nprofile\nemail',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          logout_callback_url: ''
        },

        busy: {
          profile: false, email: false, resend: 0, verify: false, password: false,
          appPassword: false, app: false
        }
      };
    },

    computed: {
      eligibleMailboxes() {
        return this.mailboxes.filter((m) => m.can_app_password);
      },
      bindableProviders() {
        return this.availableProviders.filter((p) => !p.bound);
      },
      /** 完善资料的卡片是否要收集邮箱。 */
      taskNeedsEmail() {
        return !!this.task.active && this.task.fields.indexOf('email') !== -1;
      },
      /** 卡片输入框里那个地址在地址列表里的那一行（已存下来才有）。 */
      taskEmailRow() {
        const wanted = (this.taskEmail || '').trim().toLowerCase();
        if (!wanted) return null;
        return this.emails.filter((e) => String(e.email).toLowerCase() === wanted)[0] || null;
      },
      taskEmailVerified() {
        return !!(this.taskEmailRow && this.taskEmailRow.verified);
      },
      /** 输入框下面那行提示：下一步该做什么。 */
      taskEmailHint() {
        if (this.taskEmailVerified) return '这个地址已经确认过了，可以直接点「保存并继续」。';
        if (this.taskEmailRow) {
          return this.emailWindow(this.taskEmailRow)
            + '。点邮件里的链接完成确认；没收到就用左边的按钮再发一封。';
        }
        return '填一个你本人能收信的地址，点「发送确认邮件」。确认之前应用收不到这个邮箱，'
          + '所以先把邮件里的链接点掉，再点「保存并继续」。';
      }
    },

    mounted() {
      // The task banner and the password section are the reason the user is here.
      if (this.focusPassword) {
        this.tab = 'security';
      } else if (this.task.active) {
        this.tab = 'profile';
      }
      this.reloadAll();
    },

    methods: {
      /** 把存储的 UTC 时间按访问者本机时区渲染。 */
      fmtTime: IdP.fmtTime,
      /** 应用专用密码被阻止的原因（服务端返回错误码）。 */
      blockerLabel(code) {
        return code ? IdP.reason({ data: { error: code } }) : '';
      },
      /** 审核状态的中文文案。 */
      reviewLabel(status) {
        return { approved: '已通过', pending: '待审核', rejected: '已驳回' }[status] || status;
      },
      reloadAll() {
        this.loadEmails();
        this.loadMailboxes();
        this.loadAppPasswords();
        this.loadSessions();
        this.loadAuthorizations();
        this.loadExternalAccounts();
        this.loadSecurityLogs();
        if (this.canDevelop) {
          this.loadMyApps();
        }
      },

      // -- lazy completion -------------------------------------------------
      /**
       * Save what the waiting application needs, then resume its request.
       *
       * The address is the one thing that cannot be finished here on its own:
       * an application may only be handed an address the account has confirmed,
       * so while that is still missing the user stays on this page — next to the
       * 「发送确认邮件」 button — instead of being bounced back into the application
       * without the data it asked for.
       */
      async finishCompletion() {
        if (this.taskNeedsEmail && !(this.taskEmail || '').trim()) {
          ElementPlus.ElMessage.warning('请先填写邮箱地址，并点「发送确认邮件」。');
          return;
        }
        this.busy.profile = true;
        const res = await IdP.post('/account/api/profile', {
          nickname: this.profile.nickname,
          avatar_url: this.profile.avatar_url,
          bio: this.profile.bio,
          email: this.taskEmail
        });
        this.busy.profile = false;
        if (!res.ok) {
          IdP.notify(res);
          return;
        }

        // Saving never sends mail, so a still-unconfirmed address means the
        // application would receive nothing — let the server be the judge.
        if (this.taskNeedsEmail && !(res.data && res.data.email_verified)) {
          ElementPlus.ElMessage.warning(
            '邮箱还没有确认，应用还收不到它。请点邮件里的链接；没收到就点「发送确认邮件」再发一封。');
          await this.loadEmails();
          return;
        }

        window.location = this.task.return || '/account';
      },
      /**
       * 「发送确认邮件」：把这个地址存下来（如果还没存）并发一封新的确认链接。
       *
       * 已确认过的地址不会重复发信，而是直接成为主地址。
       */
      async sendTaskVerification() {
        const email = (this.taskEmail || '').trim();
        if (!email) {
          ElementPlus.ElMessage.warning('请先填写邮箱地址。');
          return;
        }
        this.busy.verify = true;
        const res = await IdP.post('/account/api/emails/send-verification', { email: email });
        this.busy.verify = false;
        if (!res.ok) {
          IdP.notify(res);
          return;
        }
        await this.loadEmails();
        if (res.data.verified) {
          ElementPlus.ElMessage.success('这个地址已经确认过了，可以点「保存并继续」。');
          return;
        }
        if (res.data.verification_sent === false) {
          ElementPlus.ElMessage.error('确认邮件没有发出去，请稍后重试。');
          return;
        }
        ElementPlus.ElMessage.success(
          '确认邮件已发到 ' + email + '。请点邮件里的链接（24 小时内有效），然后回来点「保存并继续」。');
      },
      cancelCompletion() {
        window.location = '/account';
      },

      // -- profile (includes the username) ---------------------------------
      async saveProfile() {
        this.busy.profile = true;
        const res = await IdP.post('/account/api/profile', {
          nickname: this.profile.nickname,
          avatar_url: this.profile.avatar_url,
          bio: this.profile.bio
        });
        if (!res.ok) {
          this.busy.profile = false;
          IdP.notify(res);
          return;
        }

        // The username has its own rate-limited endpoint, so it is only called
        // when it actually changed.
        const wanted = this.usernameValue.trim();
        if (wanted !== '' && wanted !== this.user.username) {
          const renamed = await IdP.post('/account/api/username', { username: wanted });
          if (!renamed.ok) {
            this.busy.profile = false;
            IdP.notify(renamed);
            return;
          }
          this.user.username = renamed.data.username;
          this.usernameValue = renamed.data.username;
        }

        this.busy.profile = false;
        IdP.notify({ ok: true }, '已保存。');
      },

      // -- email addresses -------------------------------------------------
      async loadEmails() {
        const res = await IdP.get('/account/api/emails');
        if (!res.ok) return;
        this.emails = res.data.items || [];
        // Seed the completion form with the address that is already waiting for
        // confirmation (or the confirmed one), so the button is one click away.
        if (this.taskNeedsEmail && !(this.taskEmail || '').trim()) {
          const row = this.emails.filter((e) => !e.verified)[0]
            || this.emails.filter((e) => e.verified)[0];
          if (row) this.taskEmail = String(row.email);
        }
      },
      async addEmail() {
        if (!this.newEmail) return;
        // A contact address is handed to every application that asks for the
        // `email` scope, while a mailbox only reaches the mail clients (through
        // the `mail` grant). Adding one of your admin-assigned mailboxes here
        // therefore publishes an internal address — usually not intended, and
        // never required for mail login. Ask once.
        const typed = this.newEmail.trim().toLowerCase();
        if (this.mailboxes.some((m) => String(m.address).toLowerCase() === typed)) {
          const go = await IdP.confirmAction(
            '这个地址是你被分配的邮箱。把它设为联系地址后，所有申请 email 权限的应用都会看到它；'
            + '邮件客户端不需要这样做（它们用 mail 授权登录）。仍然添加？',
            '作为联系地址添加');
          if (!go) return;
        }
        this.busy.email = true;
        const res = await IdP.post('/account/api/emails/add', { email: this.newEmail });
        this.busy.email = false;
        if (!res.ok) {
          IdP.notify(res);
          return;
        }
        this.newEmail = '';
        this.loadEmails();
        if (res.data && res.data.verification_sent === false) {
          ElementPlus.ElMessage.warning('地址已添加，但确认邮件发送失败，请稍后点击「重发验证邮件」。');
        } else {
          ElementPlus.ElMessage.success('地址已添加 —— 请点击邮件中的链接完成验证。');
        }
      },
      async primaryEmail(row) {
        const res = await IdP.post('/account/api/emails/primary', { id: row.id });
        if (IdP.notify(res, '主地址已更新。')) this.loadEmails();
      },
      /**
       * Send the confirmation link again — a new token and a new 24 hour window.
       *
       * An address whose window had already closed never gets here: the server
       * deletes it and the list refreshes without the row, so what is left to do
       * is type the address again.
       */
      async resendEmail(row) {
        this.busy.resend = row.id;
        const res = await IdP.post('/account/api/emails/resend', { id: row.id });
        this.busy.resend = 0;
        if (!res.ok) {
          IdP.notify(res);
          this.loadEmails();
          return;
        }
        if (res.data && res.data.verification_sent === false) {
          ElementPlus.ElMessage.error('确认邮件没有发出去，请稍后重试。');
          return;
        }
        ElementPlus.ElMessage.success('已重新发送确认邮件，请点击邮件中的链接（24 小时内有效）。');
        this.loadEmails();
      },
      /**
       * How long the confirmation link for an unverified address is still good for.
       *
       * `expires_at` is stored in UTC, so it is read as UTC and compared with the
       * browser's clock.
       */
      emailWindow(row) {
        // No window at all: an address that came from the migration and has
        // never had a confirmation link issued for it yet.
        if (!row.expires_at) return '还没有确认过 —— 点「重发验证邮件」即可拿到链接。';
        const iso = String(row.expires_at).replace(' ', 'T') + 'Z';
        const left = new Date(iso).getTime() - Date.now();
        if (Number.isNaN(left) || left <= 0) return '确认链接已过期 —— 请重新添加这个地址。';
        const hours = Math.floor(left / 3600000);
        return hours >= 1
          ? '确认链接剩余 ' + hours + ' 小时'
          : '确认链接剩余不到 1 小时';
      },
      async removeEmail(row) {
        const ok = await IdP.confirmAction('确定删除 ' + row.email + ' 吗？', '删除地址');
        if (!ok) return;
        const res = await IdP.post('/account/api/emails/remove', { id: row.id });
        if (IdP.notify(res, '地址已删除。')) this.loadEmails();
      },

      // -- password --------------------------------------------------------
      async savePassword() {
        this.busy.password = true;
        const res = await IdP.post('/account/api/password', {
          current_password: this.passwords.current,
          new_password: this.passwords.next,
          new_password_confirm: this.passwords.confirm
        });
        this.busy.password = false;
        if (IdP.notify(res, '密码已更新。')) {
          this.passwords = { current: '', next: '', confirm: '' };
          this.user.has_password = true;
          this.canResetWithoutCurrent = false;
        }
      },

      // -- mailboxes -------------------------------------------------------
      // Read-only: mailboxes are assigned by an administrator.
      async loadMailboxes() {
        const res = await IdP.get('/account/api/mailboxes');
        if (!res.ok) return;
        this.mailboxes = res.data.items || [];
        if (this.newAppPasswordForm.mailbox_id === null && this.eligibleMailboxes.length) {
          this.newAppPasswordForm.mailbox_id = this.eligibleMailboxes[0].id;
        }
      },

      // -- app passwords ---------------------------------------------------
      async loadAppPasswords() {
        const res = await IdP.get('/account/api/app-passwords');
        if (res.ok) this.appPasswords = res.data.items || [];
      },
      async createAppPassword() {
        if (!this.newAppPasswordForm.mailbox_id) return;
        const mailboxId = this.newAppPasswordForm.mailbox_id;
        this.busy.appPassword = true;
        const res = await IdP.post('/account/api/app-passwords/create', {
          mailbox_id: mailboxId,
          label: this.newAppPasswordForm.label,
          ttl_days: this.newAppPasswordForm.ttl_days
        });
        this.busy.appPassword = false;
        if (IdP.notify(res)) {
          // The address this password belongs to is the login name in the mail
          // client, so it is shown next to the secret itself.
          const box = this.mailboxes.filter((m) => m.id === mailboxId)[0];
          this.newAppPasswordAddress = box ? String(box.address) : '';
          this.newAppPassword = res.data.password;
          this.newAppPasswordForm.label = '';
          this.loadAppPasswords();
        }
      },
      async revokeAppPassword(row) {
        const ok = await IdP.confirmAction('确定吊销“' + row.label + '”吗？', '吊销应用专用密码');
        if (!ok) return;
        const res = await IdP.post('/account/api/app-passwords/revoke', { id: row.id });
        if (IdP.notify(res, '应用专用密码已吊销。')) this.loadAppPasswords();
      },

      // -- sessions --------------------------------------------------------
      async loadSessions() {
        const res = await IdP.get('/account/api/sessions');
        if (res.ok) this.sessions = res.data.items || [];
      },
      async revokeSession(row) {
        const res = await IdP.post('/account/api/sessions/revoke', { id: row.id });
        if (IdP.notify(res, '该会话已退出。')) this.loadSessions();
      },
      async logoutEverywhere() {
        const res = await IdP.post('/account/api/logout-all', {});
        if (IdP.notify(res, '其他会话已全部退出。')) this.loadSessions();
      },
      async globalLogout() {
        const ok = await IdP.confirmAction(
          '这会吊销所有已连接应用的授权，并在所有设备上退出登录。要继续吗？',
          '退出所有应用'
        );
        if (!ok) return;
        const res = await IdP.post('/account/api/global-logout', {});
        if (IdP.notify(res, '已在所有设备退出登录。')) {
          window.location = '/login';
        }
      },

      // -- authorizations --------------------------------------------------
      async loadAuthorizations() {
        const res = await IdP.get('/account/api/authorizations');
        if (res.ok) this.authorizations = res.data.items || [];
      },
      async revokeAuthorization(row) {
        const ok = await IdP.confirmAction('取消对 ' + row.client_name + ' 的授权？', '取消授权');
        if (!ok) return;
        const res = await IdP.post('/account/api/authorizations/revoke', { client_id: row.client_id });
        if (IdP.notify(res, '授权已取消。')) this.loadAuthorizations();
      },

      // -- linked accounts -------------------------------------------------
      async loadExternalAccounts() {
        const res = await IdP.get('/account/api/external-accounts');
        if (!res.ok) return;
        this.boundAccounts = res.data.bound || [];
        this.availableProviders = res.data.available || [];
      },
      async bindExternal(provider) {
        const res = await IdP.post('/account/api/external/bind', { provider: provider.key });
        if (res.ok && res.data.redirect) {
          window.location = res.data.redirect;
          return;
        }
        IdP.notify(res);
      },
      async unbindExternal(row) {
        const ok = await IdP.confirmAction('确定解除 ' + row.display_name + ' 的绑定吗？', '解除绑定');
        if (!ok) return;
        const res = await IdP.post('/account/api/external/unbind', { provider: row.provider });
        if (IdP.notify(res, '已解除绑定。')) this.loadExternalAccounts();
      },

      // -- my applications -------------------------------------------------
      async loadMyApps() {
        const res = await IdP.get('/account/api/apps');
        if (!res.ok) return;
        this.myApps = res.data.items || [];
        this.assignableGrants = res.data.assignable_grant_types || [];
        this.assignableResponses = res.data.assignable_response_types || [];
        // Only seed the form once: reloading the list must not wipe a
        // half-finished selection.
        if (!this.appFormSeeded) {
          if (res.data.default_grant_types) this.appForm.grant_types = res.data.default_grant_types.slice();
          if (res.data.default_response_types) this.appForm.response_types = res.data.default_response_types.slice();
          this.appFormSeeded = true;
        }
      },
      async createApp() {
        this.busy.app = true;
        const res = await IdP.post('/account/api/apps/create', {
          name: this.appForm.name,
          type: this.appForm.type,
          redirect_uris: this.appForm.redirect_uris,
          scopes: this.appForm.scopes,
          grant_types: this.appForm.grant_types.join('\n'),
          response_types: this.appForm.response_types.join('\n'),
          logout_callback_url: this.appForm.logout_callback_url
        });
        this.busy.app = false;
        if (IdP.notify(res, '已提交审核。')) {
          if (res.data.client_secret) this.newSecret = res.data.client_secret;
          this.appForm.name = '';
          this.appForm.redirect_uris = '';
          this.loadMyApps();
        }
      },
      async resetSecret(row) {
        const ok = await IdP.confirmAction('为 ' + row.name + ' 生成新的客户端密钥？', '重置密钥');
        if (!ok) return;
        const res = await IdP.post('/account/api/apps/reset-secret', { id: row.id });
        if (IdP.notify(res)) {
          this.newSecret = res.data.client_secret;
          this.loadMyApps();
        }
      },
      async deleteApp(row) {
        const ok = await IdP.confirmAction('确定删除 ' + row.name + ' 吗？', '删除应用');
        if (!ok) return;
        const res = await IdP.post('/account/api/apps/delete', { id: row.id });
        if (IdP.notify(res, '应用已删除。')) this.loadMyApps();
      },

      // -- security --------------------------------------------------------
      async loadSecurityLogs(page) {
        if (page) this.logsPage.page = page;
        const res = await IdP.get('/account/api/security-logs?page=' + this.logsPage.page + '&per_page=' + this.logsPage.per_page);
        if (!res.ok) return;
        this.securityLogs = res.data.items || [];
        this.logsPage = {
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
  app.mount('#account-app');
})();
