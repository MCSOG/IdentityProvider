/*
 * /login, /forgot, /forgot/qq and /reset — one page, three modes.
 *
 * The forms are real forms: <el-form> renders a <form>, <el-input name="...">
 * renders a real input inside it, so submitting works natively (and password
 * managers and Enter-to-submit keep working). Only the QQ login code is
 * AJAX-driven, because it needs polling.
 */
/* global Vue, ElementPlus, ElementPlusIconsVue, IdP */
(function () {
  'use strict';

  const boot = IdP.bootstrap();

  /*
   * What the page says for every value of `login_requests.status`:
   *
   *   pending   — nobody has read the code out of the chat yet
   *   verifying — the robot matched it and posted a verify code back into the
   *               chat; this is the one state that asks the *person* to do
   *               something, so its wording is the instruction
   *   verified  — confirmed; the poll delivers the session and the browser jumps
   *   expired   — the five minutes ran out
   *   cancelled — confirmed flow was called off (`/cancel` in the chat)
   *   consumed  — the code was already claimed for a session; only reachable if
   *               this browser asks again after its own successful poll (a
   *               second tab, or a redirect that never happened)
   *
   * Every state keeps the panel on screen so the reason stays visible and the
   * button can be used again; `live` tells the panel whether the code is still
   * worth acting on (countdown, copy button).
   */
  const QQ_STATES = {
    pending: {
      status: '等待机器人确认',
      hint: '向机器人发送"/login 登录码"，登录码：',
      live: true
    },
    verifying: {
      status: '正在进行身份验证',
      hint: '通过机器人身份验证以确认登录',
      live: true
    },
    verified: {
      status: '已确认',
      hint: '已确认，正在跳转…',
      live: true
    },
    expired: {
      status: '已过期',
      hint: '登录码已过期，请重新获取',
      live: false
    },
    cancelled: {
      status: '已取消',
      hint: '本次登录已被用户取消，请重新获取登录码',
      live: false
    },
    consumed: {
      status: '已使用',
      hint: '该登录码已经用过。若已登录但未跳转，请刷新页面',
      live: false
    }
  };

  const app = Vue.createApp({
    template: '#tpl-auth',

    data() {
      return {
        csrf: IdP.csrf,
        mode: boot.mode || 'signin',
        returnTo: boot.return || '/account',
        resetReturn: boot.resetReturn || '/account?reset_password=1',
        error: boot.error || '',
        notice: boot.notice || '',
        providers: boot.providers || [],
        sent: !!boot.sent,
        token: boot.token || '',
        valid: boot.valid !== false,
        form: {
          identity: '',
          password: '',
          email: boot.email || '',
          password1: '',
          password2: ''
        },
        // Resolved by the server from the `return` path: which application this
        // sign-in is for (empty for a plain sign-in).
        clientId: boot.clientId || '',
        appName: boot.appName || '',
        siteUrl: boot.siteUrl || '',
        appScopes: boot.scopes || '',
        // The QQ sign-in code: `expiresAt` is the instant the server set, and
        // `secondsLeft` is what the page prints — the countdown is a rendering
        // of the server's promise, never a second source of truth.
        qq: {
          busy: false,
          // Is the code still worth acting on? It goes false on every end state
          // (and on a failed poll), which re-arms the button below.
          live: false,
          code: '',
          status: '',
          hint: '',
          state: 'pending',
          expiresAt: 0,
          secondsLeft: 0
        },
        pollTimer: null,
        pollAttemptId: 0,
        countdownTimer: null
      };
    },

    computed: {
      qqCountdown() {
        const total = Math.max(0, this.qq.secondsLeft || 0);
        const pad = (n) => String(n).padStart(2, '0');
        return pad(Math.floor(total / 60)) + ':' + pad(total % 60);
      },
      qqTagType() {
        if (this.qq.state === 'verified') return 'success';
        if (this.qq.state === 'verifying') return 'warning';
        if (this.qq.state === 'pending') return 'info';
        // expired / cancelled / consumed / a failed poll.
        return 'danger';
      },
      /**
       * Is the login code itself still worth showing?
       *
       * `verifying` is the one state where it is not: the robot has already read
       * it, and the code that matters now is the verify code in the chat. Leaving
       * it on screen only invites sending it a second time.
       */
      qqShowCode() {
        return this.qq.state !== 'verifying';
      }
    },

    mounted() {
      // /forgot/qq deep-links straight to the QQ recovery panel.
      if (boot.qqFirst && this.mode === 'recover') this.startQq();
    },

    unmounted() {
      this.stopPolling();
      this.stopCountdown();
    },

    methods: {
      providerHref(provider) {
        return '/auth/' + encodeURIComponent(provider.key)
          + '?purpose=login&return=' + encodeURIComponent(this.returnTo);
      },

      /**
       * Mint a login code and poll until the QQ bot confirms it. The same flow
       * signs a user in and proves identity for account recovery — only the
       * landing page differs.
       */
      async startQq() {
        if (this.qq.busy || this.qq.live) return;
        this.qq.busy = true;
        this.error = '';

        const target = this.mode === 'recover' ? this.resetReturn : this.returnTo;
        // Naming the application lets the robot's message say which site is
        // being signed in to; the server re-derives it from the client record.
        const body = { redirect_uri: target };
        if (this.mode === 'recover') body.mode = 'recover';
        if (this.clientId) body.client_id = this.clientId;
        if (this.appScopes) body.meta = { scopes: this.appScopes };
        const res = await IdP.post('/oauth/create_login_code', body);

        if (!res.ok || !res.data.login_code) {
          this.qq.busy = false;
          this.error = IdP.reason(res);
          return;
        }

        this.qq.busy = false;
        this.qq.code = res.data.login_code;
        this.qq.live = true;
        this.applyQqState('pending');
        // The lifetime is the server's (`CODE_TTL`), so the page can never
        // promise a minute the robot would refuse.
        this.qq.expiresAt = Date.now() + (Number(res.data.expires_in) || 0) * 1000;
        this.qq.secondsLeft = Math.max(0, Math.round((this.qq.expiresAt - Date.now()) / 1000));
        this.startCountdown();

        const loginCode = res.data.login_code;
        const pollSecret = res.data.poll_secret;

        this.stopPolling();
        const attemptId = this.pollAttemptId;

        const schedulePoll = () => {
          this.pollTimer = setTimeout(async () => {
            if (attemptId !== this.pollAttemptId) return;

            const status = await IdP.post('/oauth/login_status', {
              login_code: loginCode,
              poll_secret: pollSecret
            });

            if (attemptId !== this.pollAttemptId) return;

            if (!status.ok) {
              this.finishQq(IdP.reason(status));
              return;
            }

            // Re-sync: a backgrounded tab throttles timers, and the stored expiry
            // is the only honest source for the remainder.
            if (status.data.expires_at) this.syncQqExpiry(status.data.expires_at);

            const state = status.data.status;
            if (state === 'verified') {
              this.applyQqState('verified');
              this.stopPolling();
              this.stopCountdown();
              window.location = status.data.redirect || target;
            } else if (state === 'expired' || state === 'cancelled' || state === 'consumed') {
              // The panel stays, showing which of the three happened.
              this.stopPolling();
              this.stopCountdown();
              this.applyQqState(state);
            } else {
              // `pending` or `verifying` — the flow continues.
              this.applyQqState(state);
              if (attemptId === this.pollAttemptId && this.qq.live) {
                schedulePoll();
              }
            }
          }, 2500);
        };

        schedulePoll();
      },

      /**
       * Show the wording that belongs to a `login_requests.status`.
       *
       * Two guard rails: the live states have a fixed order (`pending` →
       * `verifying` → `verified`) and the requests are 2.5s apart, so a slow
       * answer must not walk the page back a step; and once the flow has ended
       * (`live` is false) a response still in flight must not revive it.
       */
      applyQqState(state) {
        const rank = { pending: 0, verifying: 1, verified: 2 };
        const incoming = rank[state];
        if (incoming !== undefined
          && (!this.qq.live || (this.qq.state in rank && incoming < rank[this.qq.state]))
        ) {
          return;
        }
        const copy = QQ_STATES[state] || QQ_STATES.pending;
        this.qq.state = state;
        this.qq.status = copy.status;
        this.qq.hint = copy.hint;
        this.qq.live = copy.live;
      },

      /** A failed poll (network, or an error response): no panel state fits. */
      finishQq(message) {
        this.stopPolling();
        this.stopCountdown();
        this.qq.live = false;
        this.qq.code = '';
        this.qq.secondsLeft = 0;
        this.qq.status = '';
        this.qq.hint = '';
        this.qq.state = 'error';
        this.error = message;
      },

      startCountdown() {
        this.stopCountdown();
        this.countdownTimer = setInterval(() => {
          this.qq.secondsLeft = Math.max(0, Math.round((this.qq.expiresAt - Date.now()) / 1000));
          // The server would answer `expired` on the next poll; ending it here
          // keeps a dead code from being read off the screen. The panel stays
        this.pollAttemptId += 1;
        if (this.pollTimer) clearTimeout comes back.
          if (this.qq.secondsLeft <= 0) {
            this.stopPolling();
            this.stopCountdown();
            this.applyQqState('expired');
          }
        }, 1000);
      },

      stopCountdown() {
        if (this.countdownTimer) clearInterval(this.countdownTimer);
        this.countdownTimer = null;
      },

      stopPolling() {
        if (this.pollTimer) clearInterval(this.pollTimer);
        this.pollTimer = null;
      },

      /** Stored timestamps are UTC (see IdP.fmtTime), hence the `Z`. */
      syncQqExpiry(value) {
        const text = String(value);
        const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)
          ? text.replace(' ', 'T') + 'Z'
          : text;
        const at = Date.parse(iso);
        if (!Number.isNaN(at)) this.qq.expiresAt = at;
      },

      async copyCode() {
        const code = this.qq.code;
        if (!code) return;
        try {
          if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(code);
          } else {
            // No Clipboard API outside a secure context (local http testing).
            const field = document.createElement('textarea');
            field.value = code;
            field.setAttribute('readonly', '');
            field.style.position = 'fixed';
            field.style.top = '-1000px';
            document.body.appendChild(field);
            field.select();
            document.execCommand('copy');
            document.body.removeChild(field);
          }
          ElementPlus.ElMessage.success('登录码已复制');
        } catch (e) {
          ElementPlus.ElMessage.error('复制失败，请手动选中后复制');
        }
      }
    }
  });

  app.use(ElementPlus, { locale: IdP.elementLocale });
  IdP.registerIcons(app, ElementPlusIconsVue);
  app.mount('#auth-app');
})();
