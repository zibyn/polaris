// Package session holds Session timing, liveness and the shared ending
// statement that ends Sessions and queues their Back-Channel Logout tokens.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// LapsesAt is when a Session lapses unless it is used again: its idle
// timeout after it was last seen, but never past authTime + its lifespan
// cap. It is the one place the rule lives; callers take the time base from
// the database's now().
func LapsesAt(authTime, lastSeenAt time.Time, idleTimeout, maxLifetime time.Duration) time.Time {
	idle := lastSeenAt.Add(idleTimeout)
	cap := authTime.Add(maxLifetime)
	if idle.Before(cap) {
		return idle
	}
	return cap
}

// Live is whether a Session is live at now: not ended and not lapsed. It is
// the one definition of Session liveness.
func Live(endedAt pgtype.Timestamptz, lapsesAt, now time.Time) bool {
	return !endedAt.Valid && lapsesAt.After(now)
}

// TS wraps a time as a valid timestamptz parameter.
func TS(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}

// Secs converts the whole seconds the queries keep intervals in.
func Secs(n int32) time.Duration {
	return time.Duration(n) * time.Second
}

// State is the Session timing a writer or an ending needs, read with the
// database's now().
type State struct {
	ID         string
	UserID     string
	App        bool
	AuthTime   time.Time
	LastSeenAt time.Time
	Idle       time.Duration
	Max        time.Duration
	EndedAt    pgtype.Timestamptz
	LapsesAt   time.Time
	Now        time.Time
}

func stateFrom(id, userID string, app bool, authTime, lastSeen pgtype.Timestamptz, idleSecs, maxSecs int32,
	endedAt, lapsesAt, now pgtype.Timestamptz) State {
	return State{
		ID: id, UserID: userID, App: app,
		AuthTime: authTime.Time, LastSeenAt: lastSeen.Time,
		Idle: Secs(idleSecs), Max: Secs(maxSecs),
		EndedAt: endedAt, LapsesAt: lapsesAt.Time, Now: now.Time,
	}
}

// StateByHash reads a Session by its browser cookie hash.
func StateByHash(ctx context.Context, q *sqlc.Queries, idHash []byte) (State, error) {
	r, err := q.SessionStateByHash(ctx, idHash)
	if err != nil {
		return State{}, err
	}
	return stateFrom(r.ID, r.UserID, r.App, r.AuthTime, r.LastSeenAt, r.IdleSecs, r.MaxSecs, r.EndedAt, r.LapsesAt, r.Now), nil
}

// StateByID reads a Session by id.
func StateByID(ctx context.Context, q *sqlc.Queries, id string) (State, error) {
	r, err := q.SessionStateByID(ctx, id)
	if err != nil {
		return State{}, err
	}
	return stateFrom(r.ID, r.UserID, r.App, r.AuthTime, r.LastSeenAt, r.IdleSecs, r.MaxSecs, r.EndedAt, r.LapsesAt, r.Now), nil
}

func statesForUser(ctx context.Context, q *sqlc.Queries, userID string) ([]State, error) {
	rows, err := q.SessionStatesForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	states := make([]State, len(rows))
	for i, r := range rows {
		states[i] = stateFrom(r.ID, r.UserID, r.App, r.AuthTime, r.LastSeenAt, r.IdleSecs, r.MaxSecs, r.EndedAt, r.LapsesAt, r.Now)
	}
	return states, nil
}

// LiveByID reports whether the Session named by id is live at the
// database's now; a null id is a grant outside any Session and is live.
func LiveByID(ctx context.Context, q *sqlc.Queries, id pgtype.Text) (bool, error) {
	if !id.Valid {
		return true, nil
	}
	st, err := StateByID(ctx, q, id.String)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return Live(st.EndedAt, st.LapsesAt, st.Now), nil
}

// EndOptions parameterizes the shared ending statement.
type EndOptions struct {
	DeliveryID       string
	DeliverySep      string
	DeliveryKind     string
	DeliveryAttempts int32
	DirectClients    []string
}

// Ended is one Session ended by the shared ending statement.
type Ended struct {
	ID     string
	UserID string
}

// End ends the unended Sessions among states in the shared statement that
// also queues their logout tokens; ended_at and liveness come from the same
// database now. Lapsed Sessions are ended without a logout token.
func End(ctx context.Context, q *sqlc.Queries, states []State, o EndOptions) ([]Ended, error) {
	var ids, live []string
	var now time.Time
	payloads := map[string]facts.Facts{}
	for _, st := range states {
		if st.EndedAt.Valid {
			continue
		}
		liveNow := Live(st.EndedAt, st.LapsesAt, st.Now)
		ids = append(ids, st.ID)
		if liveNow {
			live = append(live, st.ID)
			payloads[st.ID] = facts.Logout(st.UserID, st.ID)
		}
		if now.IsZero() {
			now = st.Now
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if live == nil {
		live = []string{}
	}
	payloadJSON, err := json.Marshal(payloads)
	if err != nil {
		return nil, err
	}
	direct := o.DirectClients
	if direct == nil {
		direct = []string{}
	}
	rows, err := q.EndSessions(ctx, sqlc.EndSessionsParams{
		Now: TS(now), Ids: ids, LiveIds: live, DeliveryPayloads: payloadJSON,
		DeliveryID: o.DeliveryID, DeliverySep: o.DeliverySep, DeliveryKind: o.DeliveryKind,
		DeliveryAttempts: o.DeliveryAttempts, DirectClients: direct,
	})
	if err != nil {
		return nil, err
	}
	ended := make([]Ended, len(rows))
	for i, r := range rows {
		ended[i] = Ended{ID: r.ID, UserID: r.UserID}
	}
	return ended, nil
}

// Touch slides the idle timeout of the browser's live Session.
func Touch(ctx context.Context, q *sqlc.Queries, idHash []byte, ip, ua pgtype.Text) (sqlc.TouchSessionRow, error) {
	st, err := StateByHash(ctx, q, idHash)
	if err != nil {
		return sqlc.TouchSessionRow{}, err
	}
	if !Live(st.EndedAt, st.LapsesAt, st.Now) {
		return sqlc.TouchSessionRow{}, pgx.ErrNoRows
	}
	lapses := LapsesAt(st.AuthTime, st.Now, st.Idle, st.Max)
	return q.TouchSession(ctx, sqlc.TouchSessionParams{
		ID: st.ID, IDHash: idHash, Now: TS(st.Now), LapsesAt: TS(lapses), Ip: ip, UserAgent: ua,
	})
}

// RenewInput is the same User signing in again on their old browser cookie.
type RenewInput struct {
	OldHash, NewHash []byte
	UserID           string
	AuthTime         time.Time
	Amr              []string
	LoginMethod      string
	Ip, UserAgent    pgtype.Text
}

// Renew keeps the User's Session and gives it the new cookie and auth_time.
// No row when the old cookie is not a live Session of the User.
func Renew(ctx context.Context, q *sqlc.Queries, in RenewInput) (sqlc.RenewSessionRow, error) {
	st, err := StateByHash(ctx, q, in.OldHash)
	if err != nil {
		return sqlc.RenewSessionRow{}, err
	}
	if st.UserID != in.UserID || !Live(st.EndedAt, st.LapsesAt, st.Now) {
		return sqlc.RenewSessionRow{}, pgx.ErrNoRows
	}
	lapses := LapsesAt(in.AuthTime, st.Now, st.Idle, st.Max)
	return q.RenewSession(ctx, sqlc.RenewSessionParams{
		ID: st.ID, OldHash: in.OldHash, UserID: in.UserID, NewHash: in.NewHash, AuthTime: TS(in.AuthTime),
		Now: TS(st.Now), LapsesAt: TS(lapses), Amr: in.Amr, LoginMethod: in.LoginMethod,
		Ip: in.Ip, UserAgent: in.UserAgent,
	})
}

// Reauthenticate records that the User proved themselves again in the
// Session; the lifespan cap counts from now.
func Reauthenticate(ctx context.Context, q *sqlc.Queries, id, userID string, amr []string) error {
	st, err := StateByID(ctx, q, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.UserID != userID {
		return nil
	}
	lapses := LapsesAt(st.Now, st.LastSeenAt, st.Idle, st.Max)
	return q.Reauthenticate(ctx, sqlc.ReauthenticateParams{
		ID: id, UserID: userID, Now: TS(st.Now), LapsesAt: TS(lapses), Amr: amr,
	})
}

// EndBrowser ends the Session under the cookie hash and queues a logout
// token for each Application a live one issued tokens to; a lapsed one was
// ended by nobody and sends nothing.
func EndBrowser(ctx context.Context, q *sqlc.Queries, idHash []byte, deliveryID, deliveryKind string, attempts int32) error {
	st, err := StateByHash(ctx, q, idHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = End(ctx, q, []State{st}, EndOptions{
		DeliveryID: deliveryID, DeliverySep: ":", DeliveryKind: deliveryKind, DeliveryAttempts: attempts,
	})
	return err
}

// EndUserSessionParams describes ending one live Session of a User, as the
// account center or an admin does.
type EndUserSessionParams struct {
	ID               string
	UserID           string
	ByID             string
	ByType           string
	DeliveryID       string
	DeliveryKind     string
	DeliveryAttempts int32
}

// EndUserSession ends a live Session of the User, queues its logout tokens
// and audits session.ended. 0 when no such live Session.
func EndUserSession(ctx context.Context, pool *pgxpool.Pool, p EndUserSessionParams) (int64, error) {
	var n int64
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		st, err := StateByID(ctx, q, p.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.UserID != p.UserID || !Live(st.EndedAt, st.LapsesAt, st.Now) {
			return nil
		}
		ended, err := End(ctx, q, []State{st}, EndOptions{
			DeliveryID: p.DeliveryID, DeliverySep: ":", DeliveryKind: p.DeliveryKind, DeliveryAttempts: p.DeliveryAttempts,
		})
		if err != nil {
			return err
		}
		for _, e := range ended {
			if err := q.AuditSessionEnded(ctx, sqlc.AuditSessionEndedParams{
				UserID: pgtype.Text{String: e.UserID, Valid: true}, SessionID: e.ID, ByID: p.ByID, ByType: p.ByType,
			}); err != nil {
				return err
			}
		}
		n = int64(len(ended))
		return nil
	})
	return n, err
}

// EndUserSessions ends all of the User's unended Sessions and queues the
// logout token for each live one. Management's delivery id prefix is kept.
func EndUserSessions(ctx context.Context, q *sqlc.Queries, userID, deliveryID, deliveryKind string, attempts int32) error {
	states, err := statesForUser(ctx, q, userID)
	if err != nil {
		return err
	}
	_, err = End(ctx, q, states, EndOptions{
		DeliveryID: deliveryID, DeliverySep: ":l:", DeliveryKind: deliveryKind, DeliveryAttempts: attempts,
	})
	return err
}

// EndReusedRefreshToken handles a spent refresh token coming back: end its
// grant's Session (a grant outside any Session is deleted instead), queue
// the Session's logout tokens, and audit the reuse.
func EndReusedRefreshToken(ctx context.Context, pool *pgxpool.Pool, hash []byte, deliveryID, deliveryKind string, attempts int32) error {
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		spent, err := q.SpentRefreshGrant(ctx, hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !spent.SessionID.Valid {
			return q.DeleteGrant(ctx, spent.GrantID)
		}
		st, err := StateByID(ctx, q, spent.SessionID.String)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ended, err := End(ctx, q, []State{st}, EndOptions{
			DeliveryID: deliveryID, DeliverySep: ":", DeliveryKind: deliveryKind, DeliveryAttempts: attempts,
		})
		if err != nil {
			return err
		}
		for _, e := range ended {
			if err := q.AuditRefreshTokenReused(ctx, sqlc.AuditRefreshTokenReusedParams{
				Sub: pgtype.Text{String: e.UserID, Valid: true}, SessionID: e.ID,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// TouchTiming reads the database now and the lapses_at a touch of the
// Session would set; a sessionless grant still gets the database's now.
func TouchTiming(ctx context.Context, q *sqlc.Queries, sessionID string) (time.Time, time.Time, error) {
	if sessionID != "" {
		st, err := StateByID(ctx, q, sessionID)
		if err == nil {
			return st.Now, LapsesAt(st.AuthTime, st.Now, st.Idle, st.Max), nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, time.Time{}, err
		}
	}
	now, err := q.DatabaseNow(ctx)
	return now.Time, now.Time, err
}
