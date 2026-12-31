-- Add up migration script here

CREATE EXTENSION IF NOT EXISTS citext;

CREATE OR REPLACE FUNCTION set_updated_at()
    RETURNS TRIGGER AS
$$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE users
(
    id                uuid PRIMARY KEY     DEFAULT gen_random_uuid(),

    email             citext      NOT NULL UNIQUE,
    username          TEXT        NOT NULL UNIQUE
        CHECK (username ~ '^[a-z0-9._]{3,30}$'),

    password_hash     TEXT        NOT NULL,

    status            TEXT        NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'deleted', 'suspended')),

    email_verified_at timestamptz,
    deleted_at        timestamptz,

    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX users_status_idx ON users (status) WHERE status <> 'active';
CREATE INDEX users_deleted_idx ON users (deleted_at) WHERE deleted_at IS NOT NULL;

CREATE TABLE profiles
(
    id           uuid PRIMARY KEY     DEFAULT gen_random_uuid(),
    user_id      uuid        NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,

    name         TEXT,
    display_name TEXT,
    -- in the future, we can change the about section's max allowed char length
    about        TEXT CHECK (char_length(about) <= 500),

    avatar_url   TEXT,

    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions
(
    id                 uuid PRIMARY KEY     DEFAULT gen_random_uuid(),
    user_id            uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    user_agent         TEXT,
    device_id          TEXT,
    peer_ip            inet        NOT NULL,

    refresh_token_hash TEXT        NOT NULL UNIQUE,

    -- null means session isn't revoked yet
    revoked_at         timestamptz,
    expires_at         timestamptz NOT NULL,
    last_seen_at       timestamptz NOT NULL DEFAULT now(),

    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX sessions_user_active_idx ON sessions (user_id)
    WHERE revoked_at IS NULL;
CREATE INDEX sessions_expires_idx ON sessions (expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX sessions_device_idx ON sessions (user_id, device_id)
    WHERE revoked_at IS NULL;

CREATE TABLE tokens
(
    id         uuid PRIMARY KEY     DEFAULT gen_random_uuid(),
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope      TEXT        NOT NULL
        CHECK (scope IN ('email_verification', 'password_reset', 'change_email', 'mfa_challenge')),
    token_hash TEXT        NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX tokens_expires_idx
    ON tokens (expires_at) WHERE used_at IS NULL;

CREATE TABLE oauth_accounts
(
    id               uuid PRIMARY KEY     DEFAULT gen_random_uuid(),
    user_id          uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT        NOT NULL, -- 'google', 'apple', ...
    provider_user_id TEXT        NOT NULL,
    provided_email   citext,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX oauth_accounts_user_idx ON oauth_accounts (user_id);

CREATE TABLE mfa_settings
(
    user_id              uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    totp_secret          TEXT        NOT NULL,
    enabled              BOOLEAN     NOT NULL DEFAULT false,
    recovery_code_hashes TEXT[]      NOT NULL DEFAULT '{}',
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

-- updated_at triggers
CREATE TRIGGER users_set_updated_at
    BEFORE UPDATE
    ON users
    FOR EACH ROW
EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER profiles_set_updated_at
    BEFORE UPDATE
    ON profiles
    FOR EACH ROW
EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER sessions_set_updated_at
    BEFORE UPDATE
    ON sessions
    FOR EACH ROW
EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER mfa_settings_set_updated_at
    BEFORE UPDATE
    ON mfa_settings
    FOR EACH ROW
EXECUTE FUNCTION set_updated_at();