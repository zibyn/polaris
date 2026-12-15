-- name: PoWSecret :one
SELECT pow_secret FROM settings;

-- name: EnsurePoWSecret :execrows
-- pow_secret is generated in Go on first start (ADR 0030); an empty value
-- means none yet, and replicas starting together keep the first one written.
UPDATE settings SET pow_secret = @secret WHERE pow_secret = '';

-- name: SpendPoW :execrows
INSERT INTO pow_spent (signature, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: DeleteExpiredPoW :exec
DELETE FROM pow_spent WHERE expires_at < now();
