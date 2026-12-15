-- name: BeginTOTP :execrows
-- A new TOTP for the User to confirm, replacing one not yet confirmed; none
-- while one is confirmed.
INSERT INTO totp_credentials (user_id, secret, last_step) VALUES (@user_id, @secret, @last_step)
ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, last_step = EXCLUDED.last_step
WHERE totp_credentials.confirmed_at IS NULL;

-- name: TOTP :one
SELECT secret, confirmed_at, last_step FROM totp_credentials WHERE user_id = $1;

-- name: AcceptTOTPStep :execrows
-- Accepts a code for step: once, and never after a later one.
UPDATE totp_credentials SET last_step = @step WHERE user_id = @user_id AND last_step < @step;

-- name: ConfirmTOTP :execrows
-- Confirms the TOTP with the step of the code that confirmed it, if the TOTP
-- is still the one the code was checked against (ADR 0030): no row when it
-- was confirmed, begun again or used meanwhile.
UPDATE totp_credentials SET confirmed_at = now(), last_step = @step
WHERE user_id = @user_id AND confirmed_at IS NULL AND secret = @secret AND last_step < @step;

-- name: TwoFactorOn :one
-- When sub turned 两步验证 on; no row while it is off.
SELECT enabled_at FROM two_factor WHERE user_id = $1;

-- name: EnableTwoFactor :execrows
-- Turns 两步验证 on; no row while it is on already.
INSERT INTO two_factor (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING;

-- name: SecondFactorsOf :one
-- The raw facts behind twofactor.Factors, the one query every caller reads
-- them from (login, the account center and the management console). SMS and
-- Email are added as a second factor; SMSChannel and EmailChannel are
-- whether the Channel that sends its code is configured. Admin is whether
-- sub holds a Management API Role, AdminsNeedTwoFactor the instance setting.
SELECT EXISTS (SELECT 1 FROM two_factor t WHERE t.user_id = @sub) AS two_factor,
       EXISTS (SELECT 1 FROM totp_credentials c WHERE c.user_id = @sub AND c.confirmed_at IS NOT NULL) AS totp,
       (SELECT count(*) FROM passkeys p WHERE p.user_id = @sub) AS passkeys,
       s.passkey_login,
       EXISTS (SELECT 1 FROM identifiers i WHERE i.user_id = @sub AND i.kind = 'phone' AND i.second_factor) AS sms,
       EXISTS (SELECT 1 FROM identifiers i WHERE i.user_id = @sub AND i.kind = 'email' AND i.second_factor) AS email,
       EXISTS (SELECT 1 FROM channels ch WHERE ch.kind = 'phone') AS sms_channel,
       EXISTS (SELECT 1 FROM channels ch WHERE ch.kind = 'email') AS email_channel,
       s.admins_need_two_factor,
       EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = @sub AND r.api = 'urn:polaris:management-api') AS admin
FROM settings s;

-- name: SetIdentifierSecondFactor :execrows
-- Adds the User's Identifier of kind as a second factor, or removes it; no
-- row when it is so already, or not bound.
UPDATE identifiers SET second_factor = @added
WHERE user_id = @user_id AND kind = @kind AND second_factor <> @added;

-- name: ClearCodeFactors :exec
-- Removes the User's phone number and email as second factors.
UPDATE identifiers SET second_factor = false WHERE user_id = $1 AND second_factor;

-- name: SecondFactorIdentifier :one
-- The User's phone number or email added as a second factor; no row
-- without.
SELECT value FROM identifiers WHERE user_id = @user_id AND kind = @kind AND second_factor;

-- name: DeleteConfirmedTOTP :execrows
-- Removes the User's TOTP, leaving 两步验证 on; no row without one.
DELETE FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NOT NULL;

-- name: KeepTwoFactorOn :execrows
-- Holds 两步验证 on for the rest of the transaction: a no-op write that
-- finds it on, so a concurrent DisableTwoFactor waits for this one. No row:
-- off.
UPDATE two_factor SET enabled_at = enabled_at WHERE user_id = $1;

-- name: DisableTwoFactor :execrows
-- Turns 两步验证 off; no row when it is not on.
DELETE FROM two_factor WHERE user_id = $1;

-- name: DeleteTOTP :exec
DELETE FROM totp_credentials WHERE user_id = $1;

-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE user_id = $1;

-- name: AddRecoveryCodes :exec
INSERT INTO recovery_codes (user_id, mac) SELECT @user_id, unnest(@macs::bytea[]);

-- name: UnusedRecoveryCodes :many
-- The User's recovery codes not yet used, while 两步验证 is on.
SELECT c.mac FROM recovery_codes c
JOIN two_factor t ON t.user_id = c.user_id
WHERE c.user_id = $1 AND c.used_at IS NULL;

-- name: UseRecoveryCode :execrows
-- Uses up a recovery code. Audited.
WITH used AS (
    UPDATE recovery_codes SET used_at = now() WHERE user_id = @user_id AND mac = @mac AND used_at IS NULL
    RETURNING user_id
)
INSERT INTO audit_log (event, sub, detail) SELECT 'recovery_code.used', used.user_id, '{}'::jsonb FROM used;
