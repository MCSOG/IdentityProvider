/*
 * MCSOG ID — shared frontend runtime for the Vue + Element Plus pages.
 *
 * Vendor libraries are loaded via jsd.onmicrosoft.cn CDN (no build step):
 *   Vue 3 global build, Element Plus (global), icons, axios.
 *
 * The existing JSON APIs are reused unchanged; this file only adds the axios
 * instance, CSRF handling and a couple of helpers on top of them.
 */
/* global axios, ElementPlus */
(function () {
  'use strict';

  const csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

  const http = axios.create({
    headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' },
    withCredentials: true,
    timeout: 30000
  });

  // Every state-changing request needs the session CSRF token.
  http.interceptors.request.use((config) => {
    const method = (config.method || 'get').toLowerCase();
    if (method !== 'get' && csrf) {
      if (config.data instanceof FormData) {
        config.data.append('_csrf', csrf);
      } else {
        config.data = Object.assign({}, config.data || {}, { _csrf: csrf });
      }
    }
    return config;
  });

  /**
   * Same shape as the old fetch helper, so page logic stays a direct port:
   * { ok, status, data } and never a rejected promise.
   */
  function call(method, url, data) {
    return http.request({ method, url, data })
      .then((res) => ({ ok: true, status: res.status, data: res.data }))
      .catch((err) => {
        const response = err.response || {};
        return {
          ok: false,
          status: response.status || 0,
          data: response.data && typeof response.data === 'object' ? response.data : {},
          network: !response.status
        };
      });
  }

  /** 接口返回的错误码对应的可读文案。 */
  const MESSAGES = {
    login_required: '登录状态已过期，请重新登录。',
    forbidden: '你没有权限执行该操作。',
    rate_limit_exceeded: '尝试次数过多，请稍后再试。',
    not_found: '该内容已不存在。',
    last_admin: '不能移除最后一名管理员。',
    cannot_modify_self: '不能在这里修改你自己的账号。',
    username_taken: '该用户名已被占用。',
    username_reserved: '该用户名已被保留。',
    username_format: '必须以字母开头；只能使用字母、数字、点、下划线或连字符。',
    username_length: '用户名长度需为 3–32 个字符。',
    email_taken: '该邮箱地址已被其他账号使用。',
    already_bound: '该地址已绑定在你的账号上。',
    invalid_email: '这看起来不是有效的邮箱地址。',
    last_email: '账号至少要保留一个已验证的地址。',
    must_be_verified: '请先确认该地址 —— 我们会发送确认链接。',
    already_verified: '该地址已经验证过了。',
    nickname_required: '该账号必须填写昵称。',
    nickname_too_long: '昵称最多 64 个字符。',
    bio_too_long: '个人简介最多 500 个字符。',
    invalid_avatar_url: '头像地址需要是完整的 URL（http:// 或 https://）。',
    invalid_current_password: '当前密码不正确。',
    password_too_short: '新密码至少需要 8 个字符。',
    password_mismatch: '两次输入的密码不一致。',
    missing_owner: '请选择该邮箱归属的账号。',
    unknown_user: '不存在该用户。',
    not_admin_assigned: '需要先由管理员分配该邮箱。',
    domain_app_password_disabled: '该域名已关闭应用专用密码。',
    mailbox_not_available: '该邮箱无法使用应用专用密码。',
    not_assigned: '该邮箱不属于你。',
    inactive: '该邮箱已停用。',
    provider_not_found: '未知的登录提供商。',
    invalid_role: '未知的角色。',
    missing_field: '缺少必填字段。',
    invalid_name: '名称太短或太长。',
    invalid_type: '未知的客户端类型。',
    invalid_redirect_uris: '回调地址需填 1 到 10 个。',
    invalid_redirect_uri: '该回调地址无效。',
    invalid_logout_callback_url: '该登出回调地址无效。',
    invalid_allowed_origins: '来源格式应类似 https://app.example.com —— 只能包含 scheme、host 和可选端口。',
    not_confidential: '公开客户端没有可轮换的密钥。',
    invalid_or_duplicate_address: '该邮箱地址无效或已存在。',
    missing_address: '请输入邮箱地址。',
    missing_username: '请输入用户名。',
    missing_name: '请输入名称。',
    missing_redirect_uri: '至少需要一个回调地址。',
    invalid_action: '未知的操作。',
    exists: '该记录已存在。',
    provider_exists: '该提供商标识已存在。',
    invalid_provider_key: '请使用 2–64 个小写字母、数字、下划线或连字符。'
  };

  /**
   * Element Plus 自带的界面文案（分页、表格空状态、下拉框等）。
   * 内置的 element-plus.js 是 UMD 包，不含语言包，所以在这里提供一份中文。
   */
  const elementLocale = {
    name: 'zh-cn',
    el: {
      colorpicker: { confirm: '确定', clear: '清空', defaultLabel: '颜色选择器', defaultColor: '默认颜色', description: '当前颜色 {color}，按 Enter 键选择新颜色' },
      datepicker: {
        now: '此刻', today: '今天', cancel: '取消', clear: '清空', confirm: '确定',
        dateTablePrompt: '使用方向键与 Enter 键选择日期',
        monthTablePrompt: '使用方向键与 Enter 键选择月份',
        yearTablePrompt: '使用方向键与 Enter 键选择年份',
        selectDate: '选择日期', selectTime: '选择时间', startDate: '开始日期', startTime: '开始时间',
        endDate: '结束日期', endTime: '结束时间', prevYear: '上一年', nextYear: '下一年',
        prevMonth: '上个月', nextMonth: '下个月', year: '年', month1: '1 月', month2: '2 月',
        month3: '3 月', month4: '4 月', month5: '5 月', month6: '6 月', month7: '7 月',
        month8: '8 月', month9: '9 月', month10: '10 月', month11: '11 月', month12: '12 月',
        weeks: { sun: '日', mon: '一', tue: '二', wed: '三', thu: '四', fri: '五', sat: '六' },
        week: '周', weeksFull: {
          sun: '星期日', mon: '星期一', tue: '星期二', wed: '星期三',
          thu: '星期四', fri: '星期五', sat: '星期六'
        },
        months: {
          jan: '一月', feb: '二月', mar: '三月', apr: '四月', may: '五月', jun: '六月',
          jul: '七月', aug: '八月', sep: '九月', oct: '十月', nov: '十一月', dec: '十二月'
        }
      },
      inputNumber: { decrease: '减少数值', increase: '增加数值' },
      select: { loading: '加载中', noMatch: '无匹配数据', noData: '暂无数据', placeholder: '请选择' },
      dropdown: { toggleDropdown: '展开下拉菜单' },
      mention: { loading: '加载中' },
      messagebox: { title: '提示', confirm: '确定', cancel: '取消', error: '输入的数据不合法！', close: '关闭此对话框' },
      upload: { deleteTip: '按 Delete 键可删除', delete: '删除', preview: '查看图片', continue: '继续上传' },
      slider: { defaultLabel: '滑块介于最小值和最大值之间', defaultRangeStartLabel: '选择起始值', defaultRangeEndLabel: '选择结束值' },
      table: { emptyText: '暂无数据', selectAllLabel: '全选', selectNoneLabel: '取消全选', sortAsc: '升序排列', sortDesc: '降序排列', filterTitle: '筛选' },
      pagination: {
        goto: '前往', pagesize: '条/页', total: '共 {total} 条', pageClassifier: '页', page: '页',
        prev: '上一页', next: '下一页', currentPage: '当前页', prevPages: '向前 {pager} 页',
        nextPages: '向后 {pager} 页', pageLabel: '页码', totalLabel: '总条数', pager: '页码导航'
      },
      dialog: { close: '关闭此对话框' },
      drawer: { close: '关闭此对话框' },
      popconfirm: { confirmButtonText: '确定', cancelButtonText: '取消' },
      tour: { next: '下一步', previous: '上一步', finish: '结束导览' }
    }
  };

  function reason(result) {
    const code = result && result.data ? result.data.error : null;
    if (!code) {
      return result && result.network
        ? '无法连接服务器。'
        : '出错了，请重试。';
    }
    return MESSAGES[code] || code;
  }

  /** Show an Element Plus toast for the outcome of an API call. */
  function notify(result, successMessage) {
    if (result.ok) {
      if (successMessage) ElementPlus.ElMessage.success(successMessage);
      return true;
    }
    ElementPlus.ElMessage.error(reason(result));
    return false;
  }

  /** 破坏性操作前的确认对话框。 */
  function confirmAction(message, title) {
    return ElementPlus.ElMessageBox.confirm(message, title || '请确认', {
      confirmButtonText: '确定',
      cancelButtonText: '取消',
      type: 'warning'
    }).then(() => true).catch(() => false);
  }

  /**
   * Format a stored timestamp for the person reading the page.
   *
   * Everything is *stored* in UTC (no DST surprises, and the app, the database
   * and the QQ robot all agree on what "now" is) — but nobody should be *shown*
   * UTC: `2026-10-14 02:08:34` is 10:08 for a user in UTC+8. The API hands out
   * the stored string, so it is read as UTC here and rendered in whatever time
   * zone the browser is in.
   */
  function fmtTime(value) {
    const text = value === null || value === undefined ? '' : String(value);
    if (text === '') return '';
    // MySQL DATETIME (`YYYY-MM-DD HH:MM:SS`, always UTC) or ISO 8601.
    const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)
      ? text.replace(' ', 'T') + 'Z'
      : text;
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return text;
    // A fixed shape (`2026-10-14 10:08:34`) rather than a locale-dependent one:
    // the same string in every browser, and the same shape as the stored value
    // so the two can be compared at a glance.
    const pad = (n) => String(n).padStart(2, '0');
    return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate())
      + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
  }

  /** The browser's own time zone, for the hint next to a list of times. */
  function timeZone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (e) {
      return '';
    }
  }

  window.IdP = {
    csrf,
    get: (url) => call('get', url),
    post: (url, data) => call('post', url, data || {}),
    reason,
    notify,
    confirmAction,
    fmtTime,
    timeZone,

    /** Element Plus 组件自身文案的中文语言包，页面初始化时传给它的插件选项。 */
    elementLocale,

    /** Read the whole page payload the PHP view embedded as JSON. */
    bootstrap: (id) => {
      const el = document.getElementById(id || 'page-data');
      if (!el) return {};
      try {
        return JSON.parse(el.textContent || '{}');
      } catch (e) {
        return {};
      }
    },

    /** Register every Element Plus icon as a global component. */
    registerIcons(app, icons) {
      Object.keys(icons || {}).forEach((name) => {
        if (name !== 'default') app.component(name, icons[name]);
      });
    }
  };
})();
