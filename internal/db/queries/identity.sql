-- name: Setup :one
SELECT setup_token, setup_done FROM settings;

-- name: SetSetupToken :execrows
-- No row when a token was made meanwhile, or setup closed.
UPDATE settings SET setup_token = $1 WHERE setup_token IS NULL AND NOT setup_done;

-- name: CloseSetup :execrows
-- No row when another Bootstrap closed it first: only one owner comes of it.
UPDATE settings SET setup_token = NULL, setup_done = true WHERE NOT setup_done;

-- name: CreateUser :exec
-- The new User also picks up every default Role, in the same statement, so
-- every creation path (code or password sign-up, Provider, bootstrap) agrees
-- and the set is whatever the default Roles are at that moment.
WITH new_user AS (
    INSERT INTO users (id, status) VALUES (@id, @status)
    RETURNING id
)
INSERT INTO user_roles (user_id, api, role)
SELECT u.id, r.api, r.key FROM new_user u JOIN roles r ON r.default_role;

-- name: AddIdentifier :exec
INSERT INTO identifiers (user_id, kind, value, second_factor) VALUES (@user_id, @kind, @value, @second_factor);

-- name: BindIdentifier :exec
-- Adds an Identifier to an existing User (logging in binds a verified one),
-- queuing user.updated.
WITH put AS (
    INSERT INTO identifiers (user_id, kind, value, second_factor)
    VALUES (@user_id, @kind, @value, @second_factor)
)
INSERT INTO webhook_deliveries (id, client_id, kind, attempts, payload)
SELECT @delivery_id::text || ':' || @user_id::text || ':' || a.client_id, a.client_id,
       @delivery_kind::text, @delivery_attempts::int,
       jsonb_build_object('type', 'user.updated', 'sub', @user_id::text, 'changed', ARRAY[@kind::text])
    FROM applications a
    WHERE a.webhook_url IS NOT NULL;

-- name: ReplaceIdentifier :execrows
-- Sets a User's Identifier of a kind, replacing the one they had. Audited
-- with who did it, without the values, and queues user.updated when the
-- value changes; the hooks CTE reads the row as it was before.
WITH put AS (
    INSERT INTO identifiers (user_id, kind, value, second_factor)
    SELECT users.id, @kind, @value, @second_factor FROM users WHERE users.id = @user_id
    ON CONFLICT (user_id, kind) DO UPDATE SET value = EXCLUDED.value
    RETURNING identifiers.user_id
), hooks AS (
    INSERT INTO webhook_deliveries (id, client_id, kind, attempts, payload)
    SELECT @delivery_id::text || ':' || put.user_id || ':' || a.client_id, a.client_id,
           @delivery_kind::text, @delivery_attempts::int,
           jsonb_build_object('type', 'user.updated', 'sub', put.user_id, 'changed', ARRAY[@kind::text])
    FROM put JOIN applications a ON a.webhook_url IS NOT NULL
    WHERE NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.user_id = put.user_id AND i.kind = @kind AND i.value = @value)
)
INSERT INTO audit_log (event, sub, detail)
SELECT 'identifier.replaced', put.user_id, jsonb_build_object('kind', @kind::text, 'by', @by_id::text, 'byType', NULLIF(@by_type::text, '')) FROM put;

-- name: SetPassword :exec
INSERT INTO passwords (user_id, hash) VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash;

-- name: AssignRole :exec
INSERT INTO user_roles (user_id, api, role) VALUES ($1, $2, $3);

-- name: CountOwners :one
-- Only an active owner counts: a 待激活 owner can sign in but gets no token,
-- so they cannot administer the instance.
SELECT count(*) FROM user_roles ur JOIN users u ON u.id = ur.user_id
WHERE ur.api = 'urn:polaris:management-api' AND ur.role = 'owner'
  AND u.disabled_at IS NULL AND u.status = 'active';

-- name: RehashPassword :exec
-- Not a password change: the same password, stored as argon2id.
UPDATE passwords SET hash = @new WHERE user_id = @user_id AND hash = @old;

-- name: PasswordByIdentifier :one
SELECT i.user_id, p.hash, (u.disabled_at IS NOT NULL)::boolean AS disabled
FROM identifiers i JOIN passwords p USING (user_id) JOIN users u ON u.id = i.user_id
WHERE i.value = $1;

-- name: PasswordLogin :one
SELECT password_login FROM settings;

-- name: UserByIdentifier :one
SELECT i.user_id, (u.disabled_at IS NOT NULL)::boolean AS disabled
FROM identifiers i JOIN users u ON u.id = i.user_id WHERE i.value = $1;

-- name: UserIdentifiers :many
SELECT kind, value FROM identifiers WHERE user_id = $1;

-- name: NeedsPhone :one
-- The instance requires a phone number and the User has none.
SELECT (s.require_phone AND NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.user_id = $1 AND i.kind = 'phone'))::boolean
FROM settings s;

-- name: Terms :one
SELECT terms_url, privacy_url, terms_version, terms_url_en, privacy_url_en FROM settings;

-- name: NeedsConsent :one
-- The instance has terms and the User has not agreed to this version.
SELECT (s.terms_version <> '' AND NOT EXISTS (
    SELECT 1 FROM consents c WHERE c.user_id = $1 AND c.version = s.terms_version))::boolean
FROM settings s;

-- name: RecordConsent :exec
INSERT INTO consents (user_id, version, client_id) VALUES ($1, $2, $3);

-- name: SetUserPending :exec
-- 管理员创建的 User 进入待激活 (ADR 0016). 单独一条语句, 不并进 CreateUser:
-- 默认 Role 的定义只有那一处, 每条创建途径才都一致.
UPDATE users SET status = 'pending' WHERE id = $1;

-- name: UserPending :one
-- 待激活 predicate: pending 且未禁用; 禁用永远优先 (一个禁用的 User 根本登录不了).
SELECT (status = 'pending' AND disabled_at IS NULL)::boolean FROM users WHERE id = $1;

-- name: ActivateUser :execrows
-- 强制改密 (ADR 0016): 待激活的 User 写进自己的密码, 随即激活.
-- 单独一条通路, 不复用账号中心的 PutPassword — 那条要求近期重新认证, 而
-- 重新认证对开了两步验证的 User 一律拒绝密码和验证码, 2FA 用户会卡死.
-- put 挂在 activated 上, 只有这一行真的还是 pending 才写得进去: 重放一个
-- 已激活账号的 auth_session 改不动密码, 也不会多记一条审计.
WITH activated AS (
    UPDATE users SET status = 'active' WHERE users.id = @user_id AND users.status = 'pending' RETURNING users.id
), put AS (
    INSERT INTO passwords (user_id, hash) SELECT activated.id, @hash FROM activated
    ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash
    RETURNING user_id
)
INSERT INTO audit_log (event, sub, detail)
SELECT 'password.changed', put.user_id, jsonb_build_object('by', put.user_id, 'byType', 'user') FROM put;

-- name: MaySignUp :one
-- Whether value may be signed in with by code (ADR 0021): a User holds it,
-- or the instance is open to new ones.
SELECT (s.open_registration OR EXISTS (SELECT 1 FROM identifiers i WHERE i.value = @value::text))::boolean
FROM settings s;

-- name: RegistrationOpen :one
SELECT open_registration FROM settings;
