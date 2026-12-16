-- ===========================================================================
-- MCSOG ID — unified IdP schema (MySQL 8.0+ / MariaDB 10.6+)
-- ===========================================================================
--
-- Idempotent: safe to run on a fresh or existing installation.
--
-- Usage:
--   * Web installer: open https://your-host/install.php — it executes all
--     schema statements above the installer end marker at the bottom.
--   * CLI install:   mysql -u root -p mcsog_idp < database/install.sql
-- ===========================================================================

SET NAMES utf8mb4;

-- ---------------------------------------------------------------------------
-- Identity
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    email VARCHAR(255) DEFAULT NULL,
    email_verified TINYINT(1) NOT NULL DEFAULT 0,
    password_hash VARCHAR(255) DEFAULT NULL,
    qq_id BIGINT DEFAULT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'user',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME DEFAULT NULL,
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    UNIQUE KEY uq_users_qq (qq_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_profiles (
    user_id BIGINT NOT NULL PRIMARY KEY,
    nickname VARCHAR(64) DEFAULT NULL,
    avatar_url VARCHAR(1024) DEFAULT NULL,
    bio VARCHAR(512) DEFAULT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_profiles_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sessions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    token_hash CHAR(64) NOT NULL,
    user_id BIGINT NOT NULL,
    ip VARCHAR(45) DEFAULT NULL,
    user_agent VARCHAR(255) DEFAULT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_sessions_token (token_hash),
    KEY idx_sessions_user (user_id),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Contact email addresses, GitHub-style: a user may bind several, exactly one
-- is primary, and only verified addresses can become primary. `users.email`
-- mirrors the primary row so every existing query keeps working.
CREATE TABLE IF NOT EXISTS user_emails (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    email VARCHAR(255) NOT NULL,
    is_primary TINYINT(1) NOT NULL DEFAULT 0,
    verified TINYINT(1) NOT NULL DEFAULT 0,
    verify_token_hash CHAR(64) DEFAULT NULL,
    verify_expires_at DATETIME DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_user_emails_email (email),
    KEY idx_user_emails_user (user_id),
    CONSTRAINT fk_user_emails_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Password recovery (email path). Tokens are stored hashed and single-use.
CREATE TABLE IF NOT EXISTS password_resets (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    token_hash CHAR(64) NOT NULL,
    ip VARCHAR(45) DEFAULT NULL,
    used TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    UNIQUE KEY uq_password_resets_token (token_hash),
    KEY idx_password_resets_user (user_id),
    CONSTRAINT fk_password_resets_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- Mail (Postfix / Dovecot integration)
--
-- The IdP owns the mailbox inventory and the app passwords; Postfix and
-- Dovecot read these tables with plain SQL and Dovecot verifies app passwords
-- with the built-in bcrypt scheme ({BLF-CRYPT}).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mail_domains (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL,
    active TINYINT(1) NOT NULL DEFAULT 1,
    -- App passwords are only offered for domains with this flag set.
    allow_app_password TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_mail_domains (domain)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS mailboxes (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    address VARCHAR(255) NOT NULL,
    local_part VARCHAR(128) NOT NULL,
    domain VARCHAR(255) NOT NULL,
    name VARCHAR(255) DEFAULT NULL,
    -- NULL = created by an administrator but not attached to an account yet.
    user_id BIGINT DEFAULT NULL,
    -- 1 only when an administrator created/assigned the mailbox. App passwords
    -- are restricted to admin-assigned mailboxes.
    admin_assigned TINYINT(1) NOT NULL DEFAULT 0,
    active TINYINT(1) NOT NULL DEFAULT 1,
    quota_mb INT DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_mailboxes_address (address),
    KEY idx_mailboxes_user (user_id),
    KEY idx_mailboxes_domain (domain),
    CONSTRAINT fk_mailboxes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- App passwords for IMAP/SMTP clients. password_hash is stored exactly as
-- Dovecot's SQL passdb expects it, e.g. {BLF-CRYPT}$2y$12$...
CREATE TABLE IF NOT EXISTS mail_app_passwords (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    mailbox_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    label VARCHAR(64) NOT NULL DEFAULT 'App password',
    password_hash VARCHAR(255) NOT NULL,
    last_used_at DATETIME DEFAULT NULL,
    expires_at DATETIME DEFAULT NULL,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_mail_pw_user (user_id),
    KEY idx_mail_pw_mailbox (mailbox_id),
    CONSTRAINT fk_mail_pw_mailbox FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
    CONSTRAINT fk_mail_pw_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- OAuth clients (kept compatible with the legacy oauth_clients table)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS clients (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    client_id VARCHAR(128) NOT NULL,
    client_secret_hash CHAR(64) DEFAULT NULL,
    client_secret_enc TEXT DEFAULT NULL,
    name VARCHAR(255) NOT NULL,
    type ENUM('public','confidential') NOT NULL DEFAULT 'public',
    redirect_uris JSON NOT NULL,
    domain VARCHAR(255) DEFAULT NULL,
    verification_token VARCHAR(128) DEFAULT NULL,
    verified TINYINT(1) NOT NULL DEFAULT 0,
    approved TINYINT(1) NOT NULL DEFAULT 0,
    logout_callback_url VARCHAR(1024) DEFAULT NULL,
    allowed_origins JSON DEFAULT NULL,
    scope_allowed JSON DEFAULT NULL,
    -- Per-client authorisation policy. NULL means "inherit the server default".
    --   grant_types       token-endpoint grants this client may use
    --   response_types    authorization-endpoint response types this client may use
    --   require_pkce      1 = always require PKCE, 0 = never, NULL = inherit
    grant_types JSON DEFAULT NULL,
    response_types JSON DEFAULT NULL,
    require_pkce TINYINT(1) DEFAULT NULL,
    -- Protocol profile: 'oauth2' (RFC 6749, complete) or 'oauth21' (RFC 9700:
    -- authorization code only, PKCE always, no implicit/hybrid, no password or
    -- client_credentials). Both use the same endpoints.
    protocol_version VARCHAR(16) NOT NULL DEFAULT 'oauth2',
    owner_id BIGINT DEFAULT NULL,
    -- Developer self-service review workflow.
    review_status VARCHAR(16) NOT NULL DEFAULT 'approved',
    review_note VARCHAR(512) DEFAULT NULL,
    reviewed_by BIGINT DEFAULT NULL,
    reviewed_at DATETIME DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_clients_client_id (client_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- Tokens / codes
--
-- 下面每个 hash 列都是 UNIQUE，这是**正确性要求**而不是优化：令牌是按
-- `WHERE token_hash = :h` 取一行用的，而吊销是按 `id` 改一行 —— 一旦出现重复行，
-- 重复的那行不会被吊销（令牌依旧可用）；授权码同理（`WHERE used = 0` 只标记一行，
-- 重复行还能再换一次令牌）。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS oauth_codes (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    code_hash CHAR(64) NOT NULL,
    client_id VARCHAR(128) NOT NULL,
    user_id BIGINT NOT NULL,
    redirect_uri VARCHAR(1024) DEFAULT NULL,
    code_challenge VARCHAR(255) DEFAULT NULL,
    code_challenge_method VARCHAR(10) DEFAULT NULL,
    scope JSON DEFAULT NULL,
    nonce VARCHAR(255) DEFAULT NULL,
    session_id BIGINT DEFAULT NULL,
    mail_address VARCHAR(255) DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    used TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY idx_codes_hash (code_hash),
    KEY idx_codes_client (client_id),
    KEY idx_codes_session (session_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS oauth_access_tokens (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    token_hash CHAR(64) NOT NULL,
    client_id VARCHAR(128) NOT NULL,
    -- NULL for client_credentials tokens (no resource owner).
    user_id BIGINT DEFAULT NULL,
    scope JSON DEFAULT NULL,
    -- IdP session that created this token. NULL for device-flow and
    -- client_credentials tokens (no browser session behind them).
    session_id BIGINT DEFAULT NULL,
    -- Mailbox a `mail` scope grant is bound to.
    mail_address VARCHAR(255) DEFAULT NULL,
    expires_at DATETIME NOT NULL,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY idx_access_hash (token_hash),
    KEY idx_access_client (client_id),
    KEY idx_access_user (user_id),
    KEY idx_access_session (session_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    token_hash CHAR(64) NOT NULL,
    client_id VARCHAR(128) NOT NULL,
    user_id BIGINT NOT NULL,
    scope JSON DEFAULT NULL,
    session_id BIGINT DEFAULT NULL,
    mail_address VARCHAR(255) DEFAULT NULL,
    -- 1 = issued with offline_access, so it deliberately survives logout.
    offline TINYINT(1) NOT NULL DEFAULT 0,
    expires_at DATETIME NOT NULL,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    rotation_prev_hash CHAR(64) DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY idx_refresh_hash (token_hash),
    KEY idx_refresh_client (client_id),
    KEY idx_refresh_user (user_id),
    KEY idx_refresh_session (session_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS device_flow (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    device_code_hash CHAR(64) NOT NULL,
    user_code_hash CHAR(64) NOT NULL,
    client_id VARCHAR(128) NOT NULL,
    scope JSON DEFAULT NULL,
    expires_at DATETIME NOT NULL,
    interval_seconds INT NOT NULL DEFAULT 10,
    status ENUM('pending','authorized','denied','expired') NOT NULL DEFAULT 'pending',
    last_polled_at DATETIME DEFAULT NULL,
    user_id BIGINT DEFAULT NULL,
    mail_address VARCHAR(255) DEFAULT NULL,
    UNIQUE KEY idx_device_hash (device_code_hash),
    UNIQUE KEY idx_device_user_code (user_code_hash)
) ENGINE=InnoDB;

-- Consent grants.
-- Historical revoked rows (`revoked = 1`) are intentionally kept for audit and
-- re-grant tracking, so (user_id, client_id) is NOT unique; active-grant
-- lookups filter by `revoked = 0` via `idx_authz_user_client`.
CREATE TABLE IF NOT EXISTS oauth_authorizations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    client_id VARCHAR(128) NOT NULL,
    user_id BIGINT NOT NULL,
    scope JSON DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- Last time this grant signed the user in: CONSENT_TTL is counted from
    -- here, so an application nobody has used for that long asks again.
    last_used_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    KEY idx_authz_client (client_id),
    KEY idx_authz_user (user_id),
    KEY idx_authz_user_client (user_id, client_id, revoked)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- QQ-bot sign-in codes — the robot writes this table directly
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_requests (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    login_code_hash CHAR(64) NOT NULL,
    client_id VARCHAR(128) DEFAULT NULL,
    redirect_uri VARCHAR(1024) DEFAULT NULL,
    meta JSON DEFAULT NULL,
    verify_code_hash CHAR(64) DEFAULT NULL,
    qq_id BIGINT DEFAULT NULL,
    status ENUM('pending','verifying','verified','consumed','cancelled','expired') NOT NULL DEFAULT 'pending',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    verified_at DATETIME DEFAULT NULL,
    UNIQUE KEY idx_login_code (login_code_hash),
    KEY idx_login_status (status)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- Infrastructure
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_type VARCHAR(128) NOT NULL,
    actor VARCHAR(255) DEFAULT NULL,
    client_id VARCHAR(255) DEFAULT NULL,
    ip VARCHAR(45) DEFAULT NULL,
    details JSON DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_event (event_type),
    KEY idx_audit_actor (actor),
    KEY idx_audit_client (client_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS rate_limits (
    key_name VARCHAR(255) NOT NULL PRIMARY KEY,
    window_start DATETIME NOT NULL,
    count INT NOT NULL DEFAULT 0
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nonces (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    nonce VARCHAR(128) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_nonces_nonce (nonce)
) ENGINE=InnoDB;

-- Back-channel single logout: events + per-client delivery records.
CREATE TABLE IF NOT EXISTS oauth_logout_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    sid VARCHAR(128) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_logout_events_user (user_id),
    KEY idx_logout_events_sid (sid)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS oauth_logout_notifications (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    logout_event_id BIGINT NOT NULL,
    client_id VARCHAR(128) NOT NULL,
    logout_callback_url VARCHAR(1024) NOT NULL,
    status ENUM('pending','success','failed','skipped') NOT NULL DEFAULT 'pending',
    response_code INT DEFAULT NULL,
    error_message VARCHAR(512) DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_logout_notifications_event (logout_event_id),
    KEY idx_logout_notifications_client (client_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- External identity providers (optional; bind/login against upstream OAuth)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS oauth_external_providers (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    provider_key VARCHAR(64) NOT NULL,
    preset VARCHAR(32) NOT NULL DEFAULT 'custom',
    display_name VARCHAR(128) NOT NULL,
    -- The provider's own login-button artwork (`/assets/icons/...` or https).
    logo_url VARCHAR(1024) DEFAULT NULL,
    auth_url VARCHAR(1024) NOT NULL,
    token_url VARCHAR(1024) NOT NULL,
    userinfo_url VARCHAR(1024) NOT NULL,
    client_id VARCHAR(255) NOT NULL,
    client_secret_enc TEXT NOT NULL,
    scope VARCHAR(512) DEFAULT NULL,
    auth_params JSON DEFAULT NULL,
    redirect_uri VARCHAR(1024) DEFAULT NULL,
    user_id_field VARCHAR(128) NOT NULL DEFAULT 'id',
    email_field VARCHAR(128) DEFAULT 'email',
    name_field VARCHAR(128) DEFAULT 'name',
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_external_provider (provider_key)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS oauth_user_external_accounts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    provider VARCHAR(64) NOT NULL,
    provider_user_id VARCHAR(255) NOT NULL,
    account_email VARCHAR(255) DEFAULT NULL,
    meta JSON DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_provider_account (provider, provider_user_id),
    KEY idx_user_provider (user_id, provider),
    CONSTRAINT fk_external_accounts_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Short-lived state for third-party (GitHub / Google / Microsoft / custom) login.
CREATE TABLE IF NOT EXISTS oauth_external_states (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    state_hash CHAR(64) NOT NULL,
    provider_key VARCHAR(64) NOT NULL,
    purpose ENUM('bind','login') NOT NULL DEFAULT 'login',
    user_id BIGINT DEFAULT NULL,
    next_path VARCHAR(512) DEFAULT NULL,
    expires_at DATETIME NOT NULL,
    consumed TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_external_state (state_hash),
    KEY idx_external_state_provider (provider_key),
    KEY idx_external_state_expires (expires_at)
) ENGINE=InnoDB;

-- ##### MCSOG-INSTALLER-END #####
-- Everything below this marker is skipped by public/install.php.
-- Do not move table definitions below this line.

-- ===========================================================================
-- Optional: least-privilege MySQL account for the QQ robot plugin
--
-- The robot talks to the database directly: it reads/updates `login_requests`
-- and inserts rows into `audit_logs`. Uncomment and run as a MySQL
-- administrator only if you deploy the QQ robot plugin.
--
-- Replace 'CHANGE-ME' with a strong password, replace 'localhost' with the
-- robot host if it runs on another machine, and replace `mcsog_idp` if your
-- database name differs.
-- ===========================================================================
-- CREATE USER IF NOT EXISTS 'mcsog_robot'@'localhost' IDENTIFIED BY 'CHANGE-ME';
-- GRANT SELECT, UPDATE ON mcsog_idp.login_requests TO 'mcsog_robot'@'localhost';
-- GRANT INSERT ON mcsog_idp.audit_logs TO 'mcsog_robot'@'localhost';
-- FLUSH PRIVILEGES;
