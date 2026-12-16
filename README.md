# MCSOG 统一身份认证（MCSOG ID）

一个无需 Composer、无需 Node 构建步骤的自研 **OpenID Connect (OIDC) / OAuth 2.0 & 2.1 身份提供商与单点登录系统**，支持 QQ 机器人登录、密码登录、第三方 OAuth 登录（GitHub / Google / Microsoft / QQ / 自定义）、设备授权码（Device Flow）、无头 HMAC 集成与远程 Dovecot 邮件认证。

---

## 目录

1. [系统架构与核心特性](#1-系统架构与核心特性)
2. [环境要求](#2-环境要求)
3. [全新安装与部署指南](#3-全新安装与部署指南)
4. [完整配置说明（`.env`）](#4-完整配置说明env)
5. [用户与管理员使用指南](#5-用户与管理员使用指南)
6. [OAuth 2.0 / 2.1 / OIDC 客户端接入](#6-oauth-20--21--oidc-客户端接入)
7. [高级集成（QQ 机器人 / 无头模式 / Dovecot / 登出回调）](#7-高级集成qq-机器人--无头模式--dovecot--登出回调)
8. [运维、备份与常见问题](#8-运维备份与常见问题)

---

## 1. 系统架构与核心特性

```text
浏览器 / 客户端 ──▶ Nginx / Apache（TLS 终止、安全头、静态资源）
                        │
                        ▼
                 public/index.php（前端控制器）──▶ src/routes.php
                        │
                        ▼
                 MySQL 8.0+ / MariaDB 10.6+（单库 23 张表，UTC 时间）
                        ▲
                        │（可选：直接读写 login_requests）
                    QQ 机器人
```

- **协议支持**：OIDC Discovery 1.0、OAuth 2.0 & OAuth 2.1（每客户端可选协议档案）、强制 PKCE `S256`、Authorization Code / Refresh Token（带轮换与重用检测）/ Device Flow (RFC 8628) / Client Credentials / Resource Owner Password、Token Introspection (RFC 7662) 与 Revocation (RFC 7009)。
- **安全机制**：
  - 账户密码使用 **Argon2id** 哈希；邮件应用专用密码使用 **bcrypt**（`{BLF-CRYPT}`）。
  - 所有不透明令牌与授权码仅以 `HMAC-SHA256` 哈希落库；敏感密钥（客户端密钥、外部提供商密钥）以 `AES-256-GCM`（`enc:v1:`）加密存储。
  - 授权同意页绑定服务端一次性事务令牌（`consent_tx`）；设备授权采用两步知情同意与原子状态转换；外部登录 `state` 绑定发起浏览器会话。
  - 登出回调内置 SSRF 防护（IPv4/IPv6 全量校验 + 连接层 IP 固定防 DNS 重绑定 + 禁用重定向）。
- **轻量无构建架构**：后端纯 PHP 8.1+（零 Composer 依赖）；前端基于 Vue 3 + Element Plus + Axios，第三方前端库统一通过 `https://jsd.onmicrosoft.cn` CDN 加载（固定版本号，无需构建步骤）。

---

## 2. 环境要求

| 组件 | 最低要求 | 说明 |
| :--- | :--- | :--- |
| **PHP** | **8.1+**（推荐 8.3 / 8.4） | 需开启扩展：`mysqli`、`openssl`、`mbstring`、`json`、`curl`（推荐），并支持 `PASSWORD_ARGON2ID` |
| **数据库** | **MySQL 8.0+** 或 **MariaDB 10.6+** | 使用 InnoDB 引擎与 `utf8mb4` 字符集 |
| **Web 服务器** | **Nginx** / **Apache 2.4+**（含 phpStudy） | 需将网站根目录指向 `public/`，并将非静态文件请求重写到 `public/index.php` |
| **HTTPS** | 生产环境强烈建议 | OAuth/OIDC 及安全 Cookie 依赖 HTTPS |

---

## 3. 全新安装与部署指南

### 第一步：获取代码并准备目录权限

```bash
git clone <你的仓库地址> /var/www/idp
cd /var/www/idp

# 确保 Web 服务运行用户（如 www-data / nginx）对存储目录有读写权限
# 安装阶段 Web 进程还需要对项目根目录有写权限以自动生成 .env（安装完成后可收紧为只读）
chown -R www-data:www-data storage/
chmod 750 storage storage/keys storage/logs
```

> **注意**：`storage/keys/` 存放 OIDC RSA 签名私钥，`storage/logs/` 存放运行日志，`.env` 存放数据库密码与 `APP_KEY`。这些文件和目录已包含在 `.gitignore` 中，**切勿提交到版本库**。

### 第二步：创建数据库与数据库账号

```sql
CREATE DATABASE idp CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 安装阶段需要建表权限（CREATE / ALTER / INDEX 等）
CREATE USER 'idp_user'@'127.0.0.1' IDENTIFIED BY '请替换为高强度密码';
GRANT ALL PRIVILEGES ON idp.* TO 'idp_user'@'127.0.0.1';
FLUSH PRIVILEGES;
```

> **最小权限建议**：通过 Web 安装向导完成建表后，可将日常运行数据库账号权限收敛为 `SELECT, INSERT, UPDATE, DELETE`。

### 第三步：配置 Web 服务器

站点根目录**必须指向 `public/`**，切勿直接暴露项目根目录（否则可能泄露 `.env`、`src/`、`storage/`）。

仓库已提供可直接套用的配置模板：
- Nginx：[public/nginx.conf.example](public/nginx.conf.example)
- Apache（反代 PHP-FPM）：[public/apache.conf.example](public/apache.conf.example)
- Windows / phpStudy Apache：[public/apache-phpstudy.conf.example](public/apache-phpstudy.conf.example)

修改模板中的域名（`id.example.com`）、代码路径（`/var/www/idp`）和 TLS 证书路径后重载 Web 服务。

> **关于 CSP 与前端 CDN 策略**：前端第三方库（Vue 3、Element Plus、Icons、Axios）通过 `https://jsd.onmicrosoft.cn` CDN 加载，且使用 `vue.global.prod.js` 运行时模板编译。示例配置中的 `Content-Security-Policy` 已在 `script-src`、`style-src`、`font-src` 放行 `https://jsd.onmicrosoft.cn` 并保留 `script-src` 的 `'unsafe-eval'`，请勿随意删除，否则前端页面将无法加载或挂载。

### 第四步：运行 Web 安装向导

1. 浏览器访问 `https://id.example.com/install.php`。
2. 确认页面显示的环境与扩展检查全部通过。
3. 填写：
   - **站点地址（`APP_URL`）**：例如 `https://id.example.com`（不含末尾斜杠）。
   - **数据库连接信息**：主机、端口、库名、用户名、密码。
   - **初始管理员账号**：用户名、密码（至少 8 位）、可选邮箱。
4. 提交后，安装器会自动：
   - 加独占文件锁防止并发安装；
   - 执行 [database/install.sql](database/install.sql) 中的全部建表语句（23 张表）；
   - 生成 32 字节随机 `APP_KEY`（`base64:` 格式）；
   - 创建初始管理员账号；
   - 原子写入权限为 `0600` 的 `.env` 配置文件。
5. **安装完成后的加固操作**：
   - `.env` 写入后，`/install.php` 会自动返回 `403` 禁止重复访问；为彻底安全起见，建议直接删除或移走 `public/install.php`。
   - 确认项目根目录对 Web 用户已收紧写权限（仅保留 `storage/` 可写）。
   - 如位于反向代理或 CDN 后方，请立即配置 `.env` 中的 `TRUST_PROXY` 与 `TRUSTED_PROXIES`。

### 第五步：部署后验证

安装完成后访问以下地址确认服务正常：

```bash
# 1. OIDC 发现文档（应返回 200 JSON，issuer 与 APP_URL 一致）
curl -sS https://id.example.com/.well-known/openid-configuration

# 2. JWKS 公钥集（首次访问会自动生成 RSA 密钥对到 storage/keys/ 并返回公钥）
curl -sS https://id.example.com/.well-known/jwks.json
```

打开 `https://id.example.com/login` 使用初始管理员账号登录，进入 `/admin` 管理后台。

---

## 4. 完整配置说明（`.env`）

完整配置样例见 [.env.example](.env.example)。

> **重要规则**：
> - 未写入 `.env` 的键会使用代码内置默认值；**如果把某个路径键写成空值（如 `LOG_DIR=`），空值会覆盖默认路径**，请不要将不需要修改的路径键留空写入。
> - 数据库中所有时间均按 **UTC** 存储，前端按浏览器本地时区展示，`APP_TIMEZONE` 保持 `UTC` 即可。
> - `APP_KEY` 一经投入生产**切勿随意修改**（所有令牌哈希、客户端密钥密文、外部提供商密钥均由其派生；解码后长度不得少于 16 字节）。

### 4.1 基础与数据库

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `APP_DEBUG` | `false` | 调试开关，生产环境必须为 `false` |
| `APP_NAME` | `MCSOG统一身份认证` | 站点显示名称 |
| `APP_URL` | `https://id.mcsog.top` | 对外访问完整 URL（不含末尾 `/`） |
| `APP_TIMEZONE` | `UTC` | 内部时钟时区，保持 `UTC` |
| `APP_KEY` | *(必填)* | 支持 `base64:<随机32字节base64>` 或至少 16 字节原始字符串 |
| `DB_HOST` | `127.0.0.1` | 数据库主机 |
| `DB_PORT` | `3306` | 数据库端口 |
| `DB_NAME` | `mcsog_idp` | 数据库名称 |
| `DB_USER` | `mcsog_idp` | 数据库用户名 |
| `DB_PASS` | `""` | 数据库密码 |
| `LOG_DIR` | `<项目>/storage/logs` | 日志目录（不改则不要在 `.env` 中写空值） |

### 4.2 会话、Cookie 与反向代理

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SESSION_NAME` | `mcsog_idp_session` | Session Cookie 名称 |
| `SESSION_TTL` | `2592000` (30天) | 滑动空闲过期时间（秒），活跃期间自动续期数据库与 Cookie |
| `SESSION_ABSOLUTE_TTL` | `7776000` (90天) | 会话绝对最长寿命（秒），`0` 为不限 |
| `SESSION_COOKIE_SECURE` | `""` | 留空自动按 `APP_URL`/HTTPS 判断；仅本地 HTTP 调试设为 `0` |
| `SESSION_COOKIE_DOMAIN` | `""` | 默认留空（仅当前主机有效）；如需同父域多子域共享 SSO，可设为 `.example.com` |
| `SESSION_BOUND_TOKENS` | `false` | 为 `true` 时，普通访问令牌绑定登录会话，会话结束后令牌即失效（离线刷新令牌续签不受限） |
| `SESSION_SWEEP_INTERVAL` | `300` | 过期会话机会式清理间隔（秒） |
| `TRUST_PROXY` | `false` | 经 Nginx/Apache/CDN 反向代理时设为 `true` |
| `TRUSTED_PROXIES` | `""` | 逗号分隔的可信代理 IP 或 CIDR（如 `127.0.0.1,10.0.0.0/8`）；`TRUST_PROXY=true` 且此处留空时，仅信任环回/私网 `REMOTE_ADDR` 发来的转发头 |

### 4.3 OAuth / OIDC 与安全策略

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `OIDC_ISSUER` | *(回退为 `APP_URL`)* | OIDC `iss` 标识，留空自动使用配置后的 `APP_URL` |
| `OIDC_KEY_DIR` | `<项目>/storage/keys` | RSA 签名密钥目录 |
| `OIDC_ACTIVE_KID` | `""` | 固定使用的签名密钥 `kid`；留空自动选择可用密钥；若指定不存在的 `kid` 将直接报错 |
| `AUTH_CODE_TTL` | `60` | 授权码有效期（秒） |
| `ACCESS_TOKEN_TTL` | `3600` | 访问令牌有效期（秒） |
| `REFRESH_TOKEN_TTL` | `2592000` | 刷新令牌有效期（秒） |
| `CONSENT_TTL` | `7776000` | 用户授权同意的闲置有效期（秒），`0` 表示永不过期 |
| `PASSWORD_RESET_TTL` | `1800` | 密码重置链接有效期（秒） |
| `OAUTH2_REQUIRE_PKCE` | `true` | 对 OAuth 2.0 档案下的机密客户端是否要求 PKCE（公开客户端始终强制 PKCE `S256`） |
| `OAUTH21_REQUIRE_PKCE` | `true` | 对 OAuth 2.1 档案下的机密客户端是否要求 PKCE |
| `ALLOW_PASSWORD_GRANT` | `true` | 是否允许全局启用 `password` 授权类型（仍需客户端单独勾选） |
| `ALLOW_CLIENT_CREDENTIALS` | `true` | 是否允许全局启用 `client_credentials` 授权类型 |
| `REQUIRED_PROFILE_FIELDS` | `nickname` | 逗号分隔的必填资料字段，授权前按需引导补全 |
| `EXTERNAL_LOGIN_EMAIL_MATCH` | `false` | 是否允许第三方登录按已验证邮箱自动匹配已有账号（默认关闭防接管） |
| `ALLOW_PRIVATE_CALLBACKS` | `false` | 是否允许登出回调访问内网/环回地址（仅本地开发开启） |

### 4.4 邮件与 Dovecot 认证

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `MAIL_HOST` | `""` | SMTP 服务器地址；留空时不发真实邮件并记录审计日志 |
| `MAIL_PORT` | `587` | SMTP 端口 |
| `MAIL_USER` | `""` | SMTP 用户名 |
| `MAIL_PASS` | `""` | SMTP 密码 |
| `MAIL_FROM` | `no-reply@mcsog.top` | 发件人地址 |
| `MAIL_FROM_NAME` | `MCSOG统一身份认证` | 发件人名称 |
| `MAIL_ENCRYPTION` | `tls` | `tls`（STARTTLS）、`ssl` 或 `none` |
| `MAIL_LOG_BODY` | `false` | 为 `true` 时将邮件正文写入 `storage/logs/mail-outbox-*.log`（含验证令牌，生产环境务必保持 `false`） |
| `MAIL_BCRYPT_COST` | `12` | 邮件应用专用密码 bcrypt 计算轮数 |
| `MAIL_AUTH_SECRET` | `""` | 远程 Dovecot 调用 `/oauth/mail/*` 的共享密钥；留空则关闭这组接口 |
| `MAIL_HOME_TEMPLATE` | `/var/mail/vhosts/%d/%n` | Maildir 路径模板（`%d`=域名、`%n`=本地名、`%u`=完整地址） |
| `MAIL_UID` / `MAIL_GID` | `5000` / `5000` | Dovecot userdb 返回的系统 UID/GID |

### 4.5 自动数据清理（`Maintenance`）

前端控制器会按间隔机会式执行清理（也可通过定时任务调用 `Maintenance::run()`）。单位均为秒，`0` 表示永久保留（Nonce 为防重放强制下限 `660` 秒）：

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `MAINTENANCE_ENABLED` | `true` | 是否启用自动清理 |
| `MAINTENANCE_SWEEP_INTERVAL` | `3600` | 清理触发间隔 |
| `MAINTENANCE_NONCE_RETENTION` | `3600` | HMAC Nonce 保留时长（最小强制 660 秒） |
| `MAINTENANCE_RATE_LIMIT_RETENTION` | `172800` | 限流计数记录保留时长 |
| `MAINTENANCE_CODE_RETENTION` | `86400` | 过期授权码、设备码、登录请求、外部登录 `state`、密码重置记录保留时长 |
| `MAINTENANCE_TOKEN_RETENTION` | `0` | 过期访问/刷新令牌保留时长（默认 `0` 永久保留） |
| `AUDIT_LOG_RETENTION` | `0` | 审计日志保留时长（默认 `0` 永久保留） |

---

## 5. 用户与管理员使用指南

### 5.1 角色分离模型

系统采用严格的双角色模型：
- **`user`（普通用户）**：访问 `/account` 用户中心，可修改资料/用户名/密码、管理多联系邮箱与验证、管理登录设备会话、查看与撤销应用授权、绑定/解绑第三方账号、创建邮件应用专用密码，以及在“我的应用”中创建并提交 OAuth 应用等待管理员审核。
- **`admin`（管理员）**：访问 `/admin` 管理后台，负责用户管理、客户端创建与审核、第三方登录提供商配置、邮箱域名与邮箱分配、审计日志查询。管理员不作为普通 OAuth 资源所有者。

### 5.2 密码找回与邮箱验证安全规则

- **邮箱找回密码**（`/forgot`）：仅向**已验证主邮箱**发送重置链接；重置密码后会自动吊销该账号全部会话、全部未用重置链接及全部 OAuth 令牌（含离线刷新令牌）。
- **QQ 找回密码**（`/forgot/qq`）：通过 QQ 机器人完成本人验证后，系统会颁发一个 10 分钟有效的单次服务端免原密码重置凭证，允许用户在账户页直接设置新密码。
- **邮箱验证**（`/account/emails/verify`）：点击邮件中的验证链接进入确认页，点击按钮以 `POST` + CSRF 提交完成验证，避免企业邮件安全扫描器预抓取导致误验证。

### 5.3 应用审核机制

- 普通用户在 `/account` 创建应用后默认处于 `pending` 待审核状态，**未通过审核前无法进行授权或换取任何令牌**。
- 开发者修改应用的**客户端类型（`confidential`/`public`）、回调地址、登出回调、权限范围、授权类型或响应类型**均会重新进入 `pending` 审核状态。
- 管理员在 `/admin` 审核应用时，服务端会通过 `config_hash` 校验审核目标的配置与管理员看到的完全一致，防止审核期间被篡改。

---

## 6. OAuth 2.0 / 2.1 / OIDC 客户端接入

### 6.1 发现文档与标准端点

| 用途 | 方法与路径 |
| :--- | :--- |
| OIDC Discovery | `GET /.well-known/openid-configuration`（别名 `GET /oidc/.well-known/openid-configuration`） |
| OAuth 2.0 元数据 | `GET /.well-known/oauth-authorization-server` |
| JWKS 公钥集 | `GET /.well-known/jwks.json`（别名 `GET /oidc/jwks.json`） |
| 授权端点 | `GET` / `POST /oauth/authorize` |
| 令牌端点 | `POST /oauth/token` |
| 用户信息端点 | `GET` / `POST /oauth/userinfo`（别名 `GET` / `POST /oidc/userinfo`） |
| 令牌撤销端点 | `POST /oauth/revoke` |
| 令牌内省端点 | `POST /oauth/introspect` |
| 设备授权端点 | `POST /oauth/device_authorize` |
| 设备用户验证页 | `GET` / `POST /device` |
| 登出端点 | `POST /logout`（本地表单需 `_csrf`；别名 `/oidc/logout`） |
| SEO / GEO 发现端点 | `GET /robots.txt`、`GET /sitemap.xml`、`GET /llms.txt` |

### 6.2 Scope 与 Claims

| Scope | 说明 | 返回 Claims |
| :--- | :--- | :--- |
| `openid` | OIDC 基础标识 | `sub`（以及兼容的基础身份字段） |
| `profile` | 基本资料 | `name`、`preferred_username`、`nickname`、`picture`、`profile`、`updated_at` |
| `email` | 联系邮箱 | `email`、`email_verified` |
| `qq` | 绑定的 QQ 号 | `qq_id` |
| `mail` | 管理员分配的邮箱账号（需已分配有效邮箱） | `email`、`mailbox`（绑定单个所选邮箱） |
| `offline_access` | 颁发可离线续签的 `refresh_token` | 在令牌响应中返回 `refresh_token` |

### 6.3 授权码流程（推荐，强制 PKCE `S256`）

1. 客户端生成 43–128 字符的 `code_verifier`（字符集 `A-Za-z0-9-._~`），计算：
   ```text
   code_challenge = BASE64URL(SHA256(code_verifier))
   ```
2. 重定向用户到：
   ```text
   GET /oauth/authorize
     ?response_type=code
     &client_id=<CLIENT_ID>
     &redirect_uri=<URL编码后的回调地址>
     &scope=openid%20profile%20email
     &state=<随机防CSRF值>
     &code_challenge=<CHALLENGE>
     &code_challenge_method=S256
   ```
   > 支持 `prompt=login`、`prompt=select_account`、`prompt=none`、`prompt=consent` 与 `max_age`。不支持 `plain` PKCE，必须显式传 `code_challenge_method=S256`。
   > 本地原生应用使用 `http://localhost` / `http://127.0.0.1` / `http://[::1]` 回调时，仅允许端口动态变化，路径与查询参数必须与注册值严格一致，且禁止包含 `#fragment`。
3. 回调收到 `code` 后，后端调用：
   ```bash
   curl -X POST https://id.example.com/oauth/token \
     -u "<CLIENT_ID>:<CLIENT_SECRET>" \
     -d "grant_type=authorization_code" \
     -d "code=<CODE>" \
     -d "redirect_uri=<回调地址>" \
     -d "code_verifier=<VERIFIER>"
   ```
4. 刷新令牌（每次刷新都会轮换新 `refresh_token`，若检测到旧令牌被重用将立即吊销该令牌家族）：
   ```bash
   curl -X POST https://id.example.com/oauth/token \
     -u "<CLIENT_ID>:<CLIENT_SECRET>" \
     -d "grant_type=refresh_token" \
     -d "refresh_token=<REFRESH_TOKEN>"
   ```

### 6.4 设备授权流程（RFC 8628）

1. 设备调用 `POST /oauth/device_authorize`（传 `client_id`、`scope`），获取 `device_code`、`user_code`、`verification_uri`（`/device`）和 `interval`。
2. 用户在浏览器访问 `/device`：
   - **第一步**：输入 `user_code` 查询待授权应用及权限列表；
   - **第二步**：核对应用名、Scope（及可选邮箱）后点击“允许授权”或“拒绝”。
3. 设备按 `interval` 轮询 `POST /oauth/token`（`grant_type=urn:ietf:params:oauth:grant-type:device_code`、`device_code=...`、`client_id=...`）换取令牌。

---

## 7. 高级集成（QQ 机器人 / 无头模式 / Dovecot / 登出回调）

### 7.1 QQ 机器人登录码集成

1. 网页或客户端调用 `POST /oauth/create_login_code`，服务端返回 `login_code`（8 位码）、`poll_secret` 与 `expires_in`，并将 `HMAC-SHA256(login_code, APP_KEY_BYTES)` 存入 `login_requests.login_code_hash`。
   > **密钥注意**：若 `.env` 中 `APP_KEY` 以 `base64:` 开头，机器人侧需先对前缀后的内容做 Base64 解码，使用解码后的原始字节作为 HMAC 密钥。
2. 用户在 QQ 中将 `login_code` 发送给机器人；机器人按哈希查找 `login_requests`，校验后向用户展示 `meta` 中的应用名称并更新 `qq_id` 与 `status = 'verified'`、`verified_at = UTC_TIMESTAMP()`。
3. 前端通过 `POST /oauth/login_status`（JSON Body 提交 `login_code` 与 `poll_secret`，或将 `poll_secret` 放入 `X-Poll-Secret` 请求头）轮询状态；验证通过后服务端将记录原子更新为 `status = 'consumed'` 并签发会话。
4. 可选的机器人专用最小权限数据库账号建号参考见 [database/install.sql](database/install.sql) 末尾注释。

### 7.2 无头模式（Headless API）

适用于无法直接跳转浏览器但需要借用 QQ 机器人完成登录的客户端：

1. 客户端构造 JSON Body（`{"client_id": "...", "redirect_uri": "...", "meta": {...}}`），使用客户端密钥生成 HMAC 签名请求头：
   - `X-Client-Id`：客户端 ID
   - `X-Timestamp`：当前 Unix 秒级时间戳（允许 ±300 秒偏差）
   - `X-Nonce`：单次随机字符串（服务端防重放去重）
   - `X-Signature`：`HMAC-SHA256("<timestamp>.<nonce>.<raw_body>", client_secret)` 的十六进制小写
2. 发送 `POST /headless/authorize`（所有参数必须放在已签名的 JSON Body 中，不支持通过 URL Query 覆盖），服务端返回：
   ```json
   {
     "login_code": "XXXXXXXX",
     "poll_secret": "高熵轮询密钥",
     "expires_in": 300
   }
   ```
3. 待 QQ 机器人验证后，客户端携带 `login_code`、`poll_secret`（及客户端所需的 PKCE `code_challenge` + `code_challenge_method=S256`）调用 `POST /oauth/poll_login` 换取 OAuth 授权码，再走标准 `/oauth/token` 换取令牌。

### 7.3 Dovecot 远程邮件认证

在 `.env` 设置高强度 `MAIL_AUTH_SECRET` 后开启以下接口（鉴权方式：请求头 `X-Mail-Auth-Secret: <密钥>` 或 HTTP Basic 密码为 `<密钥>`）：

- `POST /oauth/mail/verify`：实时校验邮箱地址 + 应用专用密码（或邮箱归属用户是否活跃），返回 Dovecot userdb 字段（`home`、`uid`、`gid`）。
- `GET/POST /oauth/mail/user`：查询单个活跃邮箱的投递信息。
- `GET/POST /oauth/mail/export`：导出 `passwd-file` 格式快照（仅包含活跃用户与有效邮箱的应用专用密码）。

此外，Dovecot 也可通过 OAuth 2.0 `XOAUTH2` 调用 `POST /oauth/introspect` 校验带 `mail` 权限的访问令牌，服务端会实时校验用户活跃状态与邮箱当前归属。

### 7.4 全局登出签名回调

在应用配置中填写 `logout_callback_url` 后，当用户在用户中心点击“全设备退出”或触发会话吊销时，IdP 会向该地址发送 `POST` JSON：

- 请求头：`Content-Type: application/json`、`X-Idp-Timestamp`、`X-Idp-Signature`（`HMAC-SHA256("<timestamp>.<raw_body>", client_secret)`）。
- Body：`{"event": "logout", "sub": "<用户sub>", "sid": "<事件ID>", "timestamp": 1700000000}`。
- 注意：该回调为本系统自定义签名协议（非标准 OIDC Back-Channel Logout JWT），OIDC Discovery 中已如实声明 `backchannel_logout_supported: false`。

---

## 8. 运维、备份与常见问题

### 8.1 必须定期备份的数据

1. **MySQL 数据库**（每日定时 `mysqldump --single-transaction`）。
2. **`.env` 配置文件**（丢失 `APP_KEY` 将导致所有已加密密钥与令牌哈希无法验证）。
3. **`storage/keys/` 目录**（RSA 签名私钥，丢失会导致已签发 ID Token 无法通过旧公钥验签）。

### 8.2 常见问题排查

- **页面空白 / Vue 未渲染**：检查浏览器控制台是否报 CSP 拦截或 `jsd.onmicrosoft.cn` 加载失败；请对照 [public/nginx.conf.example](public/nginx.conf.example) 确认 `script-src` 包含 `'self' 'unsafe-eval' https://jsd.onmicrosoft.cn`，且 `style-src` / `font-src` 已放行 `https://jsd.onmicrosoft.cn`。
- **登录后立刻掉登录 / Cookie 无法写入**：
  - 检查 `APP_URL` 是否与实际访问域名、协议（`https://`）一致；
  - 检查 `.env` 中 `SESSION_COOKIE_DOMAIN` 是否误填了其他域名（单域名部署请保持为空）；
  - 反向代理部署请确认 `TRUST_PROXY=true` 且代理正确传递 `X-Forwarded-Proto: https`。
- **所有用户触发限流或审计 IP 全是 `127.0.0.1`**：反向代理部署需设置 `TRUST_PROXY=true`，并在 `TRUSTED_PROXIES` 中填入反向代理服务器 IP/网段。
- **找不到发出的重置邮件**：未配置 `MAIL_HOST` 时系统不会发送真实 SMTP 邮件；如需在开发环境调试邮件内容，可临时将 `MAIL_LOG_BODY=true` 后查看 `storage/logs/`（生产环境务必关闭）。
- **OIDC 密钥轮换**：在 `storage/keys/` 放入新密钥对 `private-<new_kid>.pem` 与 `public-<new_kid>.pem`（公钥先落盘，等待客户端缓存 JWKS 刷新），再将 `.env` 中 `OIDC_ACTIVE_KID=<new_kid>` 切换过去，待旧令牌过期后再移除旧密钥文件。
