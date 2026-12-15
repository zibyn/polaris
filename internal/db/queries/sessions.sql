-- name: DatabaseNow :one
SELECT now()::timestamptz AS now;

-- name: SessionTimeouts :one
-- The Session's 闲置时长 and 寿命上限: the Application's, or the defaults
-- for the Session's kind (oidcstore.SessionDefaults), with the database's
-- clock so the expiry comes from one time base.
SELECT EXTRACT(EPOCH FROM COALESCE((SELECT session_idle_timeout FROM applications WHERE applications.client_id = @client_id),
                    make_interval(secs => @default_idle_secs::int)))::integer AS idle_secs,
       EXTRACT(EPOCH FROM COALESCE((SELECT session_max_lifetime FROM applications WHERE applications.client_id = @client_id),
                    make_interval(secs => @default_max_secs::int)))::integer AS max_secs,
       now()::timestamptz AS now;

-- name: CreateSession :one
-- A NULL id_hash makes an App Session. The idle timeout and lifespan cap
-- are the Application's, or the defaults given for the Session's kind
-- (oidcstore.SessionDefaults). No row for a disabled User.
--
-- lapses_at is computed by oidcstore.SessionLapsesAt from the database's
-- now and passed in, like every query that moves last_seen_at or auth_time.
INSERT INTO sessions (id, id_hash, client_id, user_id, auth_time, last_seen_at, amr, login_method, ip, user_agent, idle_timeout, max_lifetime, lapses_at)
SELECT @id, sqlc.narg(id_hash), @client_id::text, u.id, sqlc.arg(auth_time), sqlc.arg(now),
       @amr, @login_method::text, sqlc.narg(ip), sqlc.narg(user_agent),
       make_interval(secs => @idle_secs::int), make_interval(secs => @max_secs::int), sqlc.arg(lapses_at)::timestamptz
FROM users u
WHERE u.id = @user_id AND u.disabled_at IS NULL
RETURNING id, EXTRACT(EPOCH FROM idle_timeout)::integer AS idle_secs;

-- name: SessionStateByHash :one
SELECT s.id, s.user_id, (s.id_hash IS NULL)::boolean AS app, s.auth_time, s.last_seen_at,
       EXTRACT(EPOCH FROM s.idle_timeout)::integer AS idle_secs,
       EXTRACT(EPOCH FROM s.max_lifetime)::integer AS max_secs,
       s.ended_at, s.lapses_at, now()::timestamptz AS now
FROM sessions s
WHERE s.id_hash = @id_hash;

-- name: SessionStateByID :one
SELECT s.id, s.user_id, (s.id_hash IS NULL)::boolean AS app, s.auth_time, s.last_seen_at,
       EXTRACT(EPOCH FROM s.idle_timeout)::integer AS idle_secs,
       EXTRACT(EPOCH FROM s.max_lifetime)::integer AS max_secs,
       s.ended_at, s.lapses_at, now()::timestamptz AS now
FROM sessions s
WHERE s.id = @id;

-- name: SessionStatesForUser :many
SELECT s.id, s.user_id, (s.id_hash IS NULL)::boolean AS app, s.auth_time, s.last_seen_at,
       EXTRACT(EPOCH FROM s.idle_timeout)::integer AS idle_secs,
       EXTRACT(EPOCH FROM s.max_lifetime)::integer AS max_secs,
       s.ended_at, s.lapses_at, now()::timestamptz AS now
FROM sessions s
WHERE s.user_id = @user_id AND s.ended_at IS NULL
ORDER BY s.id;

-- name: TouchSession :one
-- The caller computed lapses_at from the state it read and passes the same
-- database now; the Session is no row once ended, or no longer under the
-- cookie hash it read.
UPDATE sessions SET last_seen_at = sqlc.arg(now)::timestamptz, lapses_at = sqlc.arg(lapses_at)::timestamptz,
    ip = sqlc.narg(ip), user_agent = sqlc.narg(user_agent)
WHERE sessions.id = @id AND sessions.id_hash = @id_hash AND sessions.ended_at IS NULL
RETURNING id, user_id, auth_time, amr, COALESCE(login_method, '')::text AS login_method, EXTRACT(EPOCH FROM idle_timeout)::integer AS idle_secs;

-- name: RenewSession :one
-- The same User signed in again: new cookie, new auth_time, same Session;
-- no row unless the old cookie still names the unended Session.
UPDATE sessions SET id_hash = @new_hash, auth_time = sqlc.arg(auth_time), last_seen_at = sqlc.arg(now)::timestamptz,
    lapses_at = sqlc.arg(lapses_at)::timestamptz, amr = @amr, login_method = @login_method::text,
    ip = sqlc.narg(ip), user_agent = sqlc.narg(user_agent)
WHERE sessions.id = @id AND sessions.id_hash = @old_hash AND sessions.user_id = @user_id AND sessions.ended_at IS NULL
RETURNING id, EXTRACT(EPOCH FROM idle_timeout)::integer AS idle_secs;

-- name: EndSessions :many
-- The shared end-session and logout-token enqueue. The caller passes the
-- Sessions to end and which of them are live at the same now; a lapsed
-- Session is ended without sending anything (ADR 0022). direct_clients are
-- Applications to queue for even if session_applications has not landed yet.
WITH ended AS (
    UPDATE sessions SET ended_at = sqlc.arg(now)::timestamptz
    WHERE sessions.id = ANY(@ids::text[]) AND sessions.ended_at IS NULL
    RETURNING sessions.id, sessions.user_id
), logout AS (
    INSERT INTO webhook_deliveries (id, client_id, kind, attempts, payload)
    SELECT @delivery_id::text || @delivery_sep::text || e.id || ':' || a.client_id, a.client_id,
           @delivery_kind::text, @delivery_attempts::int,
           @delivery_payloads::jsonb -> e.id
    FROM ended e
    JOIN applications a
      ON a.backchannel_logout_uri IS NOT NULL
     AND (a.client_id = ANY(@direct_clients::text[])
          OR a.client_id IN (SELECT sa.client_id FROM session_applications sa WHERE sa.session_id = e.id))
    WHERE e.id = ANY(@live_ids::text[])
)
SELECT ended.id, ended.user_id FROM ended ORDER BY ended.id;

-- name: AuditSessionEnded :exec
INSERT INTO audit_log (event, sub, detail)
VALUES ('session.ended', @user_id, jsonb_build_object('session', @session_id::text, 'by', @by_id::text, 'byType', NULLIF(@by_type::text, '')));

-- name: UserSessions :many
SELECT s.id, (s.id_hash IS NULL)::boolean AS app, s.client_id, COALESCE(a.name, s.client_id, '')::text AS application_name,
       s.auth_time, s.amr, s.last_seen_at, s.ip, s.user_agent,
       s.lapses_at AS expires_at, s.ended_at, now()::timestamptz AS now
FROM sessions s LEFT JOIN applications a USING (client_id) WHERE s.user_id = $1
ORDER BY s.last_seen_at DESC;

-- name: SessionLapses :many
SELECT s.ended_at, s.lapses_at, now()::timestamptz AS now FROM sessions s WHERE s.ended_at IS NULL;

-- name: DeleteOldSessions :exec
-- Ended or lapsed for more than 30 days (docs/spec/security-compliance.md).
DELETE FROM sessions
WHERE ended_at < now() - make_interval(days => @keep_days::int) OR lapses_at < now() - make_interval(days => @keep_days::int);
