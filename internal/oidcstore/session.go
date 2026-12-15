package oidcstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/oidcstore/session"
)

// SessionLapsesAt is when a Session lapses unless it is used again (see
// session.LapsesAt).
func SessionLapsesAt(authTime, lastSeenAt time.Time, idleTimeout, maxLifetime time.Duration) time.Time {
	return session.LapsesAt(authTime, lastSeenAt, idleTimeout, maxLifetime)
}

// SessionLive is whether a Session is live at now (see session.Live).
func SessionLive(endedAt pgtype.Timestamptz, lapsesAt, now time.Time) bool {
	return session.Live(endedAt, lapsesAt, now)
}

// RenewInput is the same User signing in again on their old browser cookie.
type RenewInput = session.RenewInput

// EndUserSessionParams describes ending one live Session of a User.
type EndUserSessionParams = session.EndUserSessionParams

// Reauthenticate records that the User proved themselves again in the Session.
func Reauthenticate(ctx context.Context, q *sqlc.Queries, id, userID string, amr []string) error {
	return session.Reauthenticate(ctx, q, id, userID, amr)
}

// EndUserSession ends a live Session of the User, queues its logout tokens
// and audits session.ended.
func EndUserSession(ctx context.Context, pool *pgxpool.Pool, p EndUserSessionParams) (int64, error) {
	return session.EndUserSession(ctx, pool, p)
}

// EndUserSessions ends all of the User's unended Sessions and queues the
// logout token for each live one.
func EndUserSessions(ctx context.Context, q *sqlc.Queries, userID, deliveryID, deliveryKind string, attempts int32) error {
	return session.EndUserSessions(ctx, q, userID, deliveryID, deliveryKind, attempts)
}

// EndReusedRefreshToken handles a spent refresh token coming back.
func EndReusedRefreshToken(ctx context.Context, pool *pgxpool.Pool, hash []byte, deliveryID, deliveryKind string, attempts int32) error {
	return session.EndReusedRefreshToken(ctx, pool, hash, deliveryID, deliveryKind, attempts)
}

// TouchSession slides the idle timeout of the browser's live Session.
func (s *Store) TouchSession(ctx context.Context, idHash []byte, ip, ua pgtype.Text) (sqlc.TouchSessionRow, error) {
	return session.Touch(ctx, s.q, idHash, ip, ua)
}

// RenewSession keeps the User's Session and gives it the new cookie and auth_time.
func (s *Store) RenewSession(ctx context.Context, in RenewInput) (sqlc.RenewSessionRow, error) {
	return session.Renew(ctx, s.q, in)
}

// EndBrowserSession ends the Session under the cookie hash and queues its
// logout tokens.
func (s *Store) EndBrowserSession(ctx context.Context, idHash []byte, deliveryID, deliveryKind string, attempts int32) error {
	return session.EndBrowser(ctx, s.q, idHash, deliveryID, deliveryKind, attempts)
}

func ts(t time.Time) pgtype.Timestamptz {
	return session.TS(t)
}
