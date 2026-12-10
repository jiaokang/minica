-- MiniCA schema，启动时幂等执行
-- WAL 模式由 DataSourceConfig 在连接初始化时设置

CREATE TABLE IF NOT EXISTS ca_root (
    ca_ref       TEXT PRIMARY KEY,
    alias        TEXT NOT NULL,
    algo         TEXT NOT NULL,
    subject_dn   TEXT NOT NULL,
    source       TEXT NOT NULL,
    has_key      INTEGER NOT NULL DEFAULT 0,
    is_default   INTEGER NOT NULL DEFAULT 0,
    cert_der     BLOB NOT NULL,
    not_before   TEXT NOT NULL,
    not_after    TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificate (
    cert_sn       TEXT PRIMARY KEY,
    cert_type     TEXT NOT NULL,
    key_algo      TEXT NOT NULL,
    subject_dn    TEXT NOT NULL,
    ca_ref        TEXT NOT NULL,
    pair_cert_sn  TEXT,
    enc_key_der   BLOB,
    key_id        TEXT,
    origin        TEXT NOT NULL,
    old_cert_sn   TEXT,
    not_before    TEXT NOT NULL,
    not_after     TEXT NOT NULL,
    revoked_at    TEXT,
    revoke_reason TEXT,
    cert_der      BLOB NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cert_ca_ref   ON certificate(ca_ref);
CREATE INDEX IF NOT EXISTS idx_cert_key_id   ON certificate(key_id);
CREATE INDEX IF NOT EXISTS idx_cert_pair     ON certificate(pair_cert_sn);

CREATE TABLE IF NOT EXISTS ca_state (
    ca_ref     TEXT PRIMARY KEY,
    crl_number INTEGER NOT NULL DEFAULT 0,
    crl_der    BLOB,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_user (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
