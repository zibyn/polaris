-- name: AccountSession :one
-- The live Session an account center request comes from, and whether the
-- User is 待激活: no token is ever issued to such a User (ADR 0016), so the
-- flag is normally false — read here rather than in a second query so every
-- request pays nothing extra for the check.
SELECT s.auth_time, (u.status = 'pending' AND u.disabled_at IS NULL)::boolean AS pending,
       s.ended_at, s.lapses_at, now()::timestamptz AS now
FROM sessions s JOIN users u ON u.id = s.user_id
WHERE s.id = @id AND s.user_id = @user_id;

-- name: AccountUser :one
-- The account center's own User row; the second-factor facts (including
-- Passkey login, the admin Role and Channel settings) come only from
-- twofactor.SecondFactors (SecondFactorsOf).
SELECT u.created_at,
       COALESCE((SELECT json_agg(json_build_object('kind', i.kind, 'value', i.value) ORDER BY i.kind)
                 FROM identifiers i WHERE i.user_id = u.id), '[]')::jsonb AS identifiers,
       EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = u.id) AS has_password,
       -- The password login setting lets this User use a password.
       (s.password_login = 'on')::boolean AS password_allowed,
       -- When 两步验证 was turned on; null while it is off.
       (SELECT t.enabled_at FROM two_factor t WHERE t.user_id = u.id) AS two_factor_since,
       (SELECT count(*) FROM recovery_codes c WHERE c.user_id = u.id AND c.used_at IS NULL) AS recovery_codes_left
FROM users u, settings s
WHERE u.id = $1;

-- name: OwnsPasskey :one
-- Whether passkey_id is one of the User's Passkeys; the account center's
-- last-Passkey administrator guard answers 404, not 409, for another's.
SELECT EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = @user_id AND p.id = @passkey_id::text);

-- name: Reauthenticate :exec
-- The User proved themselves again in this Session; the lifespan cap
-- counts from now and lapses_at is computed by oidcstore.SessionLapsesAt
-- (see CreateSession for lapses_at).
UPDATE sessions SET auth_time = sqlc.arg(now)::timestamptz, amr = @amr, lapses_at = sqlc.arg(lapses_at)::timestamptz
WHERE id = @id AND user_id = @user_id;

-- name: LoginPaths :one
-- What a User could sign in with (docs/spec/identity.md#不变式).
SELECT COALESCE(array_agg(kind ORDER BY kind) FILTER (WHERE kind IS NOT NULL), '{}')::text[] AS identifiers,
       -- A password is no way in while password login is off.
       EXISTS (SELECT 1 FROM passwords p, settings s
               WHERE p.user_id = $1 AND s.password_login = 'on') AS password_counts,
       EXISTS (SELECT 1 FROM external_identities e JOIN providers pr ON pr.id = e.provider
               WHERE e.user_id = $1 AND pr.enabled) AS has_external_identity
FROM identifiers WHERE user_id = $1;

-- name: RemoveIdentifier :execrows
-- Audited as done by the User; queues user.updated.
WITH gone AS (
    DELETE FROM identifiers WHERE user_id = @user_id AND kind = @kind RETURNING user_id
), hooks AS (
    INSERT INTO webhook_deliveries (id, client_id, kind, attempts, payload)
    SELECT @delivery_id::text || ':' || gone.user_id || ':' || a.client_id, a.client_id,
           @delivery_kind::text, @delivery_attempts::int,
           jsonb_build_object('type', 'user.updated', 'sub', gone.user_id, 'changed', ARRAY[@kind::text])
    FROM gone JOIN applications a ON a.webhook_url IS NOT NULL
)
INSERT INTO audit_log (event, sub, detail)
SELECT 'identifier.removed', gone.user_id, jsonb_build_object('kind', @kind::text, 'by', gone.user_id, 'byType', 'user') FROM gone;

-- name: PutPassword :exec
-- Audited as done by the User.
WITH put AS (
    INSERT INTO passwords (user_id, hash) VALUES (@user_id, @hash)
    ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash
)
INSERT INTO audit_log (event, sub, detail)
VALUES ('password.changed', @user_id::text, jsonb_build_object('by', @user_id::text, 'byType', 'user'));

-- name: RemovePassword :execrows
-- Audited as done by the User.
WITH gone AS (
    DELETE FROM passwords WHERE user_id = @user_id RETURNING user_id
)
INSERT INTO audit_log (event, sub, detail)
SELECT 'password.removed', gone.user_id, jsonb_build_object('by', gone.user_id, 'byType', 'user') FROM gone;

-- name: UserConsents :many
SELECT version, client_id, at FROM consents WHERE user_id = $1 ORDER BY at;

-- name: UserAudit :many
-- The audit events about a User, oldest first.
SELECT at, event, detail FROM audit_log WHERE sub = $1 ORDER BY id;
