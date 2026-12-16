/*
 * /device — RFC 8628 device authorization (one page, three states).
 *
 * The code is submitted as a normal form post; the server answers with the same
 * page in its success state.
 */
/* global Vue, ElementPlus, ElementPlusIconsVue, IdP */
(function () {
  'use strict';

  const boot = IdP.bootstrap();

  const app = Vue.createApp({
    template: '#tpl-device',

    data() {
      return {
        csrf: IdP.csrf,
        userCode: boot.userCode || '',
        username: boot.username === undefined ? null : boot.username,
        error: boot.error || '',
        success: !!boot.success,
        confirm: !!boot.confirm,
        clientName: boot.clientName || '',
        scopes: boot.scopes || [],
        mailboxes: boot.mailboxes || [],
        mailAddress: boot.mailAddress || (boot.mailboxes && boot.mailboxes[0] ? boot.mailboxes[0].address : ''),
        loginHref: boot.loginHref || '/login'
      };
    }
  });

  app.use(ElementPlus, { locale: IdP.elementLocale });
  IdP.registerIcons(app, ElementPlusIconsVue);
  app.mount('#device-app');
})();
