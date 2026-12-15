-- +goose Up

-- Finish ADR 0030 (audit finding 13): the schema stores data, Go decides
-- business behaviour. The 待激活 predicate is computed by every query that
-- asks it from status and disabled_at; disabled still wins.
DROP INDEX users_pending_idx;
ALTER TABLE users DROP COLUMN pending;
ALTER TABLE users ALTER COLUMN status DROP DEFAULT;

-- Business values are passed explicitly by Go, never taken from a column
-- default. Settings is a singleton row seeded by the migrations; writes read
-- and update it, so only its storage id keeps a default.
ALTER TABLE settings
    ALTER COLUMN password_login DROP DEFAULT,
    ALTER COLUMN setup_done DROP DEFAULT,
    ALTER COLUMN daily_send_limit DROP DEFAULT,
    ALTER COLUMN require_phone DROP DEFAULT,
    ALTER COLUMN pow_secret DROP DEFAULT,
    ALTER COLUMN terms_url DROP DEFAULT,
    ALTER COLUMN privacy_url DROP DEFAULT,
    ALTER COLUMN terms_version DROP DEFAULT,
    ALTER COLUMN audit_retention_days DROP DEFAULT,
    ALTER COLUMN admins_need_two_factor DROP DEFAULT,
    ALTER COLUMN passkey_login DROP DEFAULT,
    ALTER COLUMN open_registration DROP DEFAULT,
    ALTER COLUMN terms_url_en DROP DEFAULT,
    ALTER COLUMN privacy_url_en DROP DEFAULT,
    ALTER COLUMN brand_name DROP DEFAULT,
    ALTER COLUMN brand_logo DROP DEFAULT,
    ALTER COLUMN brand_color DROP DEFAULT;
-- pow_secret is now generated in Go on first start (pow.New).
UPDATE settings SET pow_secret = '';

ALTER TABLE applications
    ALTER COLUMN builtin DROP DEFAULT,
    ALTER COLUMN refresh_tokens DROP DEFAULT,
    ALTER COLUMN require_role DROP DEFAULT,
    ALTER COLUMN token_auth_method DROP DEFAULT,
    ALTER COLUMN jwks DROP DEFAULT;

ALTER TABLE apis ALTER COLUMN builtin DROP DEFAULT;
ALTER TABLE permissions ALTER COLUMN builtin DROP DEFAULT;
ALTER TABLE roles ALTER COLUMN builtin DROP DEFAULT, ALTER COLUMN default_role DROP DEFAULT;
ALTER TABLE providers ALTER COLUMN enabled DROP DEFAULT;
ALTER TABLE provider_logins ALTER COLUMN reauth DROP DEFAULT;
ALTER TABLE identifiers ALTER COLUMN second_factor DROP DEFAULT;
ALTER TABLE oidc_grants ALTER COLUMN auth_code_spent DROP DEFAULT;
ALTER TABLE codes ALTER COLUMN attempts DROP DEFAULT;
ALTER TABLE totp_credentials ALTER COLUMN last_step DROP DEFAULT;

-- Ids come from Go as parameters, not from the database.
ALTER TABLE sessions ALTER COLUMN id DROP DEFAULT;
ALTER TABLE passkeys ALTER COLUMN id DROP DEFAULT;
ALTER TABLE webhook_deliveries
    ALTER COLUMN id DROP DEFAULT,
    ALTER COLUMN kind DROP DEFAULT,
    ALTER COLUMN attempts DROP DEFAULT;

-- +goose Down

ALTER TABLE webhook_deliveries
    ALTER COLUMN id SET DEFAULT replace(gen_random_uuid()::text, '-', ''),
    ALTER COLUMN kind SET DEFAULT 'webhook',
    ALTER COLUMN attempts SET DEFAULT 0;
ALTER TABLE passkeys ALTER COLUMN id SET DEFAULT replace(gen_random_uuid()::text, '-', '');
ALTER TABLE sessions ALTER COLUMN id SET DEFAULT replace(gen_random_uuid()::text, '-', '');

ALTER TABLE totp_credentials ALTER COLUMN last_step SET DEFAULT 0;
ALTER TABLE codes ALTER COLUMN attempts SET DEFAULT 0;
ALTER TABLE oidc_grants ALTER COLUMN auth_code_spent SET DEFAULT false;
ALTER TABLE identifiers ALTER COLUMN second_factor SET DEFAULT false;
ALTER TABLE provider_logins ALTER COLUMN reauth SET DEFAULT false;
ALTER TABLE providers ALTER COLUMN enabled SET DEFAULT true;
ALTER TABLE roles ALTER COLUMN builtin SET DEFAULT false, ALTER COLUMN default_role SET DEFAULT false;
ALTER TABLE permissions ALTER COLUMN builtin SET DEFAULT false;
ALTER TABLE apis ALTER COLUMN builtin SET DEFAULT false;

ALTER TABLE applications
    ALTER COLUMN jwks SET DEFAULT '{"keys": []}'::jsonb,
    ALTER COLUMN token_auth_method SET DEFAULT 'client_secret_basic',
    ALTER COLUMN require_role SET DEFAULT false,
    ALTER COLUMN refresh_tokens SET DEFAULT true,
    ALTER COLUMN builtin SET DEFAULT false;

ALTER TABLE settings
    ALTER COLUMN brand_color SET DEFAULT '',
    ALTER COLUMN brand_logo SET DEFAULT '',
    ALTER COLUMN brand_name SET DEFAULT '',
    ALTER COLUMN privacy_url_en SET DEFAULT '',
    ALTER COLUMN terms_url_en SET DEFAULT '',
    ALTER COLUMN open_registration SET DEFAULT true,
    ALTER COLUMN passkey_login SET DEFAULT true,
    ALTER COLUMN admins_need_two_factor SET DEFAULT false,
    ALTER COLUMN audit_retention_days SET DEFAULT 180,
    ALTER COLUMN terms_version SET DEFAULT '',
    ALTER COLUMN privacy_url SET DEFAULT '',
    ALTER COLUMN terms_url SET DEFAULT '',
    ALTER COLUMN pow_secret SET DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''),
    ALTER COLUMN require_phone SET DEFAULT false,
    ALTER COLUMN daily_send_limit SET DEFAULT 1000,
    ALTER COLUMN setup_done SET DEFAULT false,
    ALTER COLUMN password_login SET DEFAULT 'on';
UPDATE settings SET pow_secret = replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')
WHERE pow_secret = '';

ALTER TABLE users ALTER COLUMN status SET DEFAULT 'active';
ALTER TABLE users ADD COLUMN pending boolean
    GENERATED ALWAYS AS (status = 'pending' AND disabled_at IS NULL) STORED NOT NULL;
CREATE INDEX ON users (pending) WHERE pending;
