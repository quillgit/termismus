CREATE TABLE users (
    id            TEXT PRIMARY KEY NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- The encrypted blob itself lives in R2 under r2_key.
CREATE TABLE vault_versions (
    id          TEXT PRIMARY KEY NOT NULL,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    r2_key      TEXT NOT NULL UNIQUE,
    blob_size   INTEGER NOT NULL,
    version     INTEGER NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX ux_vault_user_version ON vault_versions(user_id, version);

CREATE TABLE sessions (
    id          TEXT PRIMARY KEY NOT NULL,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at  TEXT NOT NULL
);

CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

-- Every R2 object that no vault_versions row references is listed here:
--   uploading: a push is writing it; the commit consumes the row.
--   deleting:  it must be removed from R2; it can never be committed any more.
CREATE TABLE blob_queue (
    r2_key     TEXT PRIMARY KEY NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('uploading', 'deleting')),
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_blob_queue_state ON blob_queue(state, created_at);

-- Fixed-window counters. Keys are HMACs, so no raw IPs or attempted emails are kept.
CREATE TABLE rate_limits (
    key          TEXT PRIMARY KEY NOT NULL,
    count        INTEGER NOT NULL,
    window_start INTEGER NOT NULL
);

CREATE INDEX idx_rate_limits_window ON rate_limits(window_start);
