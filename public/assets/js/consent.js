/*
 * /oauth/authorize — the consent screen (and the error state for a request that
 * cannot be served).
 *
 * The decision is a plain form post: both buttons live in one <el-form>, and the
 * pressed button contributes its own name/value, so no JS is needed to tell
 * "allow" from "deny".
 */
/* global Vue, ElementPlus, ElementPlusIconsVue, IdP */
(function () {
  'use strict';

  const boot = IdP.bootstrap();

  const app = Vue.createApp({
    template: '#tpl-consent',

    data() {
      return {
        csrf: IdP.csrf,
        error: boot.error || '',
        errorDescription: boot.errorDescription || '',
        clientName: boot.clientName || '',
        displayName: boot.displayName || '',
        scopes: boot.scopes || [],
        consentTx: boot.consentTx || (boot.params && boot.params.consent_tx) || '',
        params: boot.params || {},
        mailboxes: boot.mailboxes || [],
        // The address is always chosen here; assigned mailboxes have no primary.
        mailAddress: boot.mailboxes && boot.mailboxes.length ? boot.mailboxes[0].address : ''
      };
    },

    computed: {
      wantsMail() {
        return this.scopes.some((scope) => scope.key === 'mail');
      }
    }
  });

  app.use(ElementPlus, { locale: IdP.elementLocale });
  IdP.registerIcons(app, ElementPlusIconsVue);
  app.mount('#consent-app');
})();
