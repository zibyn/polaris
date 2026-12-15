-- name: LockSends :exec
-- Serialises sends so two requests cannot both pass a limit.
-- ponytail: one global lock; per-Identifier locks if sends get busy.
SELECT pg_advisory_xact_lock(hashtext('sends'));

-- name: SendCounts :one
SELECT count(*) FILTER (WHERE identifier = @identifier AND sent_at > @minute_ago) AS identifier_minute,
       count(*) FILTER (WHERE identifier = @identifier AND sent_at > @hour_ago) AS identifier_hour,
       count(*) FILTER (WHERE identifier = @identifier) AS identifier_day,
       count(*) FILTER (WHERE ip = @ip AND sent_at > @hour_ago) AS ip_hour,
       count(*) AS instance_day,
       (SELECT daily_send_limit FROM settings) AS daily_limit
FROM sends
WHERE sent_at > @day_ago;

-- name: RecordSend :exec
INSERT INTO sends (identifier, ip, sent_at) VALUES ($1, $2, $3);

-- name: RecordInviteSend :exec
-- 注册邀请写一条 identifier 与 ip 都为空的记录: 它计入 SendCounts 的
-- instance_day (实例每日发送上限), 而按标识符、按 IP 的计数永远匹配不上
-- 它 —— 真实的标识符与 clientIP 都不为空, 邀请也不该占它们那两份额度。
INSERT INTO sends (identifier, ip, sent_at) VALUES ('', '', $1);

-- name: PutCode :exec
INSERT INTO codes (identifier, code, attempts, expires_at) VALUES (@identifier, @code, @attempts, @expires_at)
ON CONFLICT (identifier) DO UPDATE SET code = EXCLUDED.code, attempts = EXCLUDED.attempts, expires_at = EXCLUDED.expires_at;

-- name: TryCode :one
-- Counts a try before the code is compared, so parallel guesses still get
-- five in all.
UPDATE codes SET attempts = attempts + 1
WHERE identifier = @identifier AND attempts < @max_tries::int AND expires_at > @now
RETURNING code;

-- name: DeleteCode :execrows
DELETE FROM codes WHERE identifier = $1 AND code = $2;

-- name: DeleteExpiredOTP :exec
WITH c AS (DELETE FROM codes WHERE codes.expires_at < now())
DELETE FROM sends WHERE sends.sent_at < now() - make_interval(secs => @keep_secs::int);

-- name: AuditDailyCap :execrows
-- Audits hitting the daily send limit at most once a day (since day_ago): the first
-- refusal is the one worth an event, the rest are the same person pressing
-- the button again. No row when it was audited within the day.
WITH claimed AS (
    UPDATE settings SET daily_cap_audited_at = @now::timestamptz
    WHERE daily_cap_audited_at IS NULL OR daily_cap_audited_at <= @day_ago::timestamptz
    RETURNING daily_send_limit
)
INSERT INTO audit_log (event, detail)
SELECT 'send.daily_cap_reached', jsonb_build_object('limit', daily_send_limit) FROM claimed;
