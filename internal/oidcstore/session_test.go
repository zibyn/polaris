package oidcstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/oidc/goidc"
)

// An App Session is its refresh token chain: revoking the token ends it.
func TestRevokingAnAppSessionsRefreshTokenEndsIt(t *testing.T) {
	pool, keyring := setup(t)
	ctx := context.Background()
	q := sqlc.New(pool)
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	s := New(pool, keyring)
	sess, err := s.CreateSession(ctx, nil, "polaris-console", "ALICE", time.Now(), []string{"sms"}, "sms")
	if err != nil {
		t.Fatal(err)
	}
	g := &goidc.Grant{ID: "g", Subject: "ALICE", ClientID: "polaris-console", RefreshToken: "rt",
		Store: map[string]any{SessionKey: sess.ID}}
	if err := s.SaveGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	g, err = s.GrantByRefreshToken(ctx, "rt")
	if err != nil {
		t.Fatal(err)
	}
	g.RevokedAt = int(time.Now().Unix())
	if err := s.SaveGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	rows, err := q.UserSessions(ctx, "ALICE")
	if err != nil || len(rows) != 1 || SessionLive(rows[0].EndedAt, rows[0].ExpiresAt.Time, rows[0].Now.Time) || !rows[0].EndedAt.Valid {
		t.Errorf("App Session after revocation: %+v %v", rows, err)
	}
}

// CreateSession takes the 闲置时长 and 寿命上限 of the Session's kind unless
// the Application sets them, and the device from ctx.
func TestCreateSession(t *testing.T) {
	pool, keyring := setup(t)
	s := New(pool, keyring)
	q := sqlc.New(pool)
	ctx := WithDevice(context.Background(), "203.0.113.7", "Firefox")
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := CreateApplication(ctx, pool, Application{ClientID: "short", Name: "short", RedirectURIs: []string{"https://rp/cb"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE applications SET session_idle_timeout = '1 hour', session_max_lifetime = '2 hours' WHERE client_id = 'short'"); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		name     string
		idHash   []byte
		clientID string
		age      time.Duration // auth_time this long ago, so the 寿命上限 comes first
		idle     time.Duration
		lapses   time.Duration // from auth_time
	}{
		{"browser", []byte("cookie"), "polaris-console", 85 * day, 30 * day, 90 * day},
		{"browser idle", []byte("cookie3"), "polaris-console", 2 * day, 30 * day, 32 * day},
		{"App", nil, "polaris-console", 170 * day, 90 * day, 180 * day},
		{"Application's", []byte("cookie2"), "short", 90 * time.Minute, time.Hour, 2 * time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			authTime := time.Now().Add(-c.age).Truncate(time.Second)
			sess, err := s.CreateSession(ctx, c.idHash, c.clientID, "ALICE", authTime, []string{"pwd"}, "password")
			if err != nil {
				t.Fatal(err)
			}
			if got := time.Duration(sess.IdleSecs) * time.Second; got != c.idle {
				t.Errorf("idle = %v, want %v", got, c.idle)
			}
			rows, err := q.UserSessions(ctx, "ALICE")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.ID != sess.ID {
					continue
				}
				if r.App != (c.idHash == nil) {
					t.Errorf("app = %v", r.App)
				}
				if want := authTime.Add(c.lapses); r.ExpiresAt.Time.Before(want) || r.ExpiresAt.Time.Sub(want) > time.Second {
					t.Errorf("expires_at = %v, want %v", r.ExpiresAt.Time, want)
				}
				if r.Ip.String != "203.0.113.7" || r.UserAgent.String != "Firefox" {
					t.Errorf("device = %v %v", r.Ip, r.UserAgent)
				}
				return
			}
			t.Fatal("Session not listed")
		})
	}
}

// Whether a Session still lives is one rule (sessions.lapses_at, unended):
// the queries that check it, the console's list, the logout tokens sent when
// it is ended, and the cleanup must all agree on it.
func TestSessionLivenessAgrees(t *testing.T) {
	pool, keyring := setup(t)
	s := New(pool, keyring)
	q := sqlc.New(pool)
	ctx := context.Background()
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := CreateApplication(ctx, pool, Application{ClientID: "rp", Name: "rp", Secret: "rp-secret",
		RedirectURIs: []string{"https://rp/cb"}, BackchannelLogoutURI: "https://rp/logout"}); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	// start makes a browser Session for rp in the given state and returns
	// its id and cookie hash.
	start := func(state string) (string, []byte) {
		t.Helper()
		n++
		idHash := []byte{byte(n)}
		sess, err := s.CreateSession(ctx, idHash, "rp", "ALICE", time.Now(), []string{"pwd"}, "password")
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO session_applications (session_id, client_id) VALUES ($1, 'rp')", sess.ID)
		switch state {
		case "idle":
			exec("UPDATE sessions SET last_seen_at = now() - interval '31 days' WHERE id = $1", sess.ID)
			exec(dbtest.Relapse)
		case "capped":
			exec("UPDATE sessions SET auth_time = now() - interval '91 days' WHERE id = $1", sess.ID)
			exec(dbtest.Relapse)
		case "ended":
			exec("UPDATE sessions SET ended_at = now() WHERE id = $1", sess.ID)
		}
		exec("DELETE FROM webhook_deliveries")
		return sess.ID, idHash
	}
	logouts := func(id string) bool {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM webhook_deliveries WHERE kind = 'logout' AND payload->>'sid' = $1", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	exists := func(sql, id string) bool {
		t.Helper()
		var ok bool
		if err := pool.QueryRow(ctx, "SELECT EXISTS ("+sql+")", id).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}

	for _, c := range []struct {
		state        string
		live         bool
		expiresIn    time.Duration // from now, to the day
		deletedLater bool          // by the cleanup 31 days on
	}{
		{"live", true, 30 * day, false},
		{"idle", false, -day, true},
		{"capped", false, -day, true},
		{"ended", false, 30 * day, true},
	} {
		t.Run(c.state, func(t *testing.T) {
			id, _ := start(c.state)
			if got := exists("SELECT 1 FROM sessions WHERE id = $1 AND ended_at IS NULL AND lapses_at > now()", id); got != c.live {
				t.Errorf("live = %v", got)
			}
			rows, err := q.UserSessions(ctx, "ALICE")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.ID == id {
					active := SessionLive(r.EndedAt, r.ExpiresAt.Time, r.Now.Time)
					if active != c.live || time.Until(r.ExpiresAt.Time).Round(day) != c.expiresIn {
						t.Errorf("UserSessions: active %v, expires in %v", active, time.Until(r.ExpiresAt.Time))
					}
				}
			}

			id, idHash := start(c.state)
			if err := s.EndBrowserSession(ctx, idHash, "d", "logout", 0); err != nil {
				t.Fatal(err)
			}
			if got := logouts(id); got != c.live {
				t.Errorf("ending sent a logout token: %v", got)
			}

			id, _ = start(c.state)
			exec(`UPDATE sessions SET auth_time = auth_time - interval '31 days', last_seen_at = last_seen_at - interval '31 days',
				ended_at = ended_at - interval '31 days' WHERE id = $1`, id)
			exec(dbtest.Relapse)
			if err := q.DeleteOldSessions(ctx, 30); err != nil {
				t.Fatal(err)
			}
			if got := !exists("SELECT 1 FROM sessions WHERE id = $1", id); got != c.deletedLater {
				t.Errorf("deleted by the cleanup 31 days on: %v", got)
			}
		})
	}
}

// Every query that ends a Session, or deletes its User, queues one logout
// token per Application it issued tokens to that has a logout URI (ADR
// 0030: no trigger does it for them). A lapsed Session was ended by nobody
// and sends nothing.
func TestEveryEndingQueuesLogoutTokens(t *testing.T) {
	pool, keyring := setup(t)
	s := New(pool, keyring)
	q := sqlc.New(pool)
	ctx := context.Background()
	for _, a := range []Application{
		{ClientID: "rp", Name: "rp", Secret: "rp-secret", RedirectURIs: []string{"https://rp/cb"}, BackchannelLogoutURI: "https://rp/logout"},
		{ClientID: "rp2", Name: "rp2", Secret: "rp2-secret", RedirectURIs: []string{"https://rp2/cb"}, BackchannelLogoutURI: "https://rp2/logout"},
		{ClientID: "quiet", Name: "quiet", Secret: "quiet-secret", RedirectURIs: []string{"https://quiet/cb"}},
	} {
		if err := CreateApplication(ctx, pool, a); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	// session makes a User with a Session (an App Session for app) that
	// issued tokens to rp2 and quiet; rp is the Application it is for.
	session := func(lapsed, app bool) (sub, id string, idHash []byte) {
		t.Helper()
		n++
		sub = fmt.Sprintf("U%d", n)
		if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: sub, Status: "active"}); err != nil {
			t.Fatal(err)
		}
		if !app {
			idHash = []byte{byte(n)}
		}
		sess, err := s.CreateSession(ctx, idHash, "rp", sub, time.Now(), []string{"pwd"}, "password")
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO session_applications (session_id, client_id) VALUES ($1, 'rp2'), ($1, 'quiet')", sess.ID)
		if lapsed {
			exec("UPDATE sessions SET last_seen_at = now() - interval '100 days' WHERE id = $1", sess.ID)
			exec(dbtest.Relapse)
		}
		exec("DELETE FROM webhook_deliveries")
		return sub, sess.ID, idHash
	}
	ends := map[string]struct {
		app bool
		end func(sub, id string, idHash []byte) error
		// want for a live Session; a lapsed one always gets none.
		want []string
	}{
		"browser sign-out": {false, func(_, _ string, h []byte) error {
			return s.EndBrowserSession(ctx, h, "d", "logout", 0)
		}, []string{"rp2"}},
		"admin ends it": {false, func(sub, id string, _ []byte) error {
			_, err := EndUserSession(ctx, pool, EndUserSessionParams{ID: id, UserID: sub, ByID: "ADMIN", ByType: "user", DeliveryID: "d", DeliveryKind: "logout", DeliveryAttempts: 0})
			return err
		}, []string{"rp2"}},
		"User disabled": {false, func(sub, _ string, _ []byte) error {
			return identity.New(pool, keyring).SetDisabled(ctx, sub, true, audit.User("ADMIN"))
		}, []string{"rp2"}},
		"User deleted": {false, func(sub, _ string, _ []byte) error {
			return identity.New(pool, keyring).Delete(ctx, sub, audit.User("ADMIN"))
		}, []string{"rp2"}},
		// rp revokes: it gets one too, though its link lands in the same statement.
		"refresh token revoked": {true, func(sub, id string, _ []byte) error {
			g := &goidc.Grant{ID: "g-" + id, Subject: sub, ClientID: "rp", RefreshToken: "rt-" + id, Store: map[string]any{SessionKey: id}}
			if err := s.SaveGrant(ctx, g); err != nil {
				return err
			}
			exec("DELETE FROM session_applications WHERE session_id = $1 AND client_id = 'rp'", id)
			g.RevokedAt = int(time.Now().Unix())
			return s.SaveGrant(ctx, g)
		}, []string{"rp", "rp2"}},
		"refresh token reused": {false, func(sub, id string, _ []byte) error {
			exec("INSERT INTO oidc_grants (id, sealed, session_id, auth_code_spent) VALUES ($1, '\\x00', $2, false)", "g-"+id, id)
			exec("INSERT INTO oidc_spent_refresh_tokens (hash, grant_id) VALUES ($1, $2)", []byte("spent-"+id), "g-"+id)
			return EndReusedRefreshToken(ctx, pool, []byte("spent-"+id), "d", "logout", 0)
		}, []string{"rp2"}},
	}
	for name, c := range ends {
		for _, lapsed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, lapsed %v", name, lapsed), func(t *testing.T) {
				sub, id, idHash := session(lapsed, c.app)
				if err := c.end(sub, id, idHash); err != nil {
					t.Fatal(err)
				}
				var got []string
				if err := pool.QueryRow(ctx, `SELECT COALESCE(array_agg(client_id ORDER BY client_id), '{}')
					FROM webhook_deliveries WHERE kind = 'logout' AND payload->>'sid' = $1 AND payload->>'sub' = $2`, id, sub).Scan(&got); err != nil {
					t.Fatal(err)
				}
				want := c.want
				if lapsed {
					want = []string{}
				}
				if !slices.Equal(got, want) {
					t.Errorf("logout tokens to %v, want %v", got, want)
				}
			})
		}
	}
}

// Every query that moves last_seen_at or auth_time keeps lapses_at to the
// one rule: idle timeout after last seen, never past auth_time + lifespan
// cap. Each step first scrambles lapses_at, so a query that forgets it
// leaves the rule broken.
func TestEveryWriterKeepsLapsesAt(t *testing.T) {
	pool, keyring := setup(t)
	s := New(pool, keyring)
	q := sqlc.New(pool)
	ctx := context.Background()
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	now := func(d time.Duration) pgtype.Timestamptz {
		return pgtype.Timestamptz{Time: time.Now().Add(d), Valid: true}
	}
	day := 24 * time.Hour
	hash := []byte{1}
	// Signed in 80 days ago: the cap (90 days) comes before the idle timeout.
	sess, err := s.CreateSession(ctx, hash, "polaris-console", "ALICE", time.Now().Add(-80*day), []string{"pwd"}, "password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO oidc_grants (id, refresh_token_hash, sealed, session_id, auth_code_spent) VALUES ('g', '\\x01', '\\x00', $1, false)", sess.ID); err != nil {
		t.Fatal(err)
	}
	check := func(step string) {
		t.Helper()
		var lapses, lastSeen, auth time.Time
		var idleSec, maxSec int
		if err := pool.QueryRow(ctx, `SELECT lapses_at, last_seen_at, auth_time,
			EXTRACT(EPOCH FROM idle_timeout)::int, EXTRACT(EPOCH FROM max_lifetime)::int
			FROM sessions WHERE id = $1`, sess.ID).Scan(&lapses, &lastSeen, &auth, &idleSec, &maxSec); err != nil {
			t.Fatal(err)
		}
		want := auth.Add(time.Duration(maxSec) * time.Second)
		if idle := lastSeen.Add(time.Duration(idleSec) * time.Second); idle.Before(want) {
			want = idle
		}
		if !lapses.Equal(want) {
			t.Errorf("%s left lapses_at off the rule: %v, want %v", step, lapses, want)
		}
		if _, err := pool.Exec(ctx, "UPDATE sessions SET lapses_at = now() + interval '1 minute', last_seen_at = now() - interval '1 hour' WHERE id = $1", sess.ID); err != nil {
			t.Fatal(err)
		}
	}
	check("CreateSession")
	if _, err := s.TouchSession(ctx, hash, pgtype.Text{}, pgtype.Text{}); err != nil {
		t.Fatal(err)
	}
	check("TouchSession")
	if _, err := s.RenewSession(ctx, RenewInput{NewHash: []byte{2}, AuthTime: now(-85 * day).Time, Amr: []string{"pwd"},
		LoginMethod: "password", OldHash: hash, UserID: "ALICE"}); err != nil {
		t.Fatal(err)
	}
	check("RenewSession")
	if err := Reauthenticate(ctx, q, sess.ID, "ALICE", []string{"pwd"}); err != nil {
		t.Fatal(err)
	}
	check("Reauthenticate")
	touch := func() (pgtype.Timestamptz, pgtype.Timestamptz) {
		t.Helper()
		var auth time.Time
		var dbNow time.Time
		var idle, maxLife int
		if err := pool.QueryRow(ctx, `SELECT auth_time, EXTRACT(EPOCH FROM idle_timeout)::int,
			EXTRACT(EPOCH FROM max_lifetime)::int, now() FROM sessions WHERE id = $1`, sess.ID).
			Scan(&auth, &idle, &maxLife, &dbNow); err != nil {
			t.Fatal(err)
		}
		lapses := dbNow.Add(time.Duration(idle) * time.Second)
		if cap := auth.Add(time.Duration(maxLife) * time.Second); cap.Before(lapses) {
			lapses = cap
		}
		return pgtype.Timestamptz{Time: dbNow, Valid: true}, pgtype.Timestamptz{Time: lapses, Valid: true}
	}
	rotNow, rotLapses := touch()
	if n, err := q.RotateRefreshToken(ctx, sqlc.RotateRefreshTokenParams{OldHash: []byte{1}, NewHash: []byte{2}, ExpiresAt: now(day),
		Sealed: []byte{0}, ID: "g", Now: rotNow, LapsesAt: rotLapses}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	check("RotateRefreshToken")
	graceNow, graceLapses := touch()
	if n, err := q.GraceRotateRefreshToken(ctx, sqlc.GraceRotateRefreshTokenParams{OldHash: []byte{1}, GraceSecs: 60, NewHash: []byte{3},
		ExpiresAt: now(day), Sealed: []byte{0}, Now: graceNow, LapsesAt: graceLapses}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	check("GraceRotateRefreshToken")
}

// waitLockWaiters blocks until want sessions in this test's database are
// waiting on a lock, so a concurrent write has read its state and is about
// to update.
func waitLockWaiters(t *testing.T, pool interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM pg_locks WHERE NOT granted").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waiting lock(s), want %d", n, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Two callbacks on the same old cookie both read it live; only the first
// renews the Session, the second finds the cookie gone instead of
// overwriting the first response's new cookie.
func TestConcurrentRenewsKeepOneCookie(t *testing.T) {
	pool, keyring := setup(t)
	ctx := context.Background()
	q := sqlc.New(pool)
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	s := New(pool, keyring)
	oldHash := []byte("old")
	sess, err := s.CreateSession(ctx, oldHash, "polaris-console", "ALICE", time.Now(), []string{"pwd"}, "password")
	if err != nil {
		t.Fatal(err)
	}
	// Hold the Session row so both renews read the live old state and then
	// wait to update.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var locked string
	if err := tx.QueryRow(ctx, "SELECT id FROM sessions WHERE id = $1 FOR UPDATE", sess.ID).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	hashes := [][]byte{[]byte("new-1"), []byte("new-2")}
	errs := make([]error, 2)
	var done sync.WaitGroup
	done.Add(2)
	for i, h := range hashes {
		go func() {
			defer done.Done()
			_, errs[i] = s.RenewSession(ctx, RenewInput{
				OldHash: oldHash, NewHash: h, UserID: "ALICE", AuthTime: time.Now(),
				Amr: []string{"pwd"}, LoginMethod: "password",
			})
		}()
	}
	waitLockWaiters(t, pool, 2)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	done.Wait()
	ok, refused := 0, 0
	var winner []byte
	for i, err := range errs {
		switch {
		case err == nil:
			ok++
			winner = hashes[i]
		case errors.Is(err, pgx.ErrNoRows):
			refused++
		default:
			t.Errorf("renew: %v", err)
		}
	}
	if ok != 1 || refused != 1 {
		t.Fatalf("%d renewed, %d found the cookie gone; want 1 and 1: %v", ok, refused, errs)
	}
	var got []byte
	if err := pool.QueryRow(ctx, "SELECT id_hash FROM sessions WHERE id = $1", sess.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, winner) {
		t.Errorf("id_hash = %q, want the winner's %q", got, winner)
	}
}

// A Touch or Renew that read a live Session before it was ended must not
// update it after the end.
func TestSessionWritesFailAfterInFlightEnd(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(context.Context, *Store, RenewInput) error
	}{
		{"Touch", func(ctx context.Context, s *Store, in RenewInput) error {
			_, err := s.TouchSession(ctx, in.OldHash, pgtype.Text{}, pgtype.Text{})
			return err
		}},
		{"Renew", func(ctx context.Context, s *Store, in RenewInput) error {
			_, err := s.RenewSession(ctx, in)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pool, keyring := setup(t)
			ctx := context.Background()
			q := sqlc.New(pool)
			if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			s := New(pool, keyring)
			oldHash := []byte("old")
			sess, err := s.CreateSession(ctx, oldHash, "polaris-console", "ALICE", time.Now(), []string{"pwd"}, "password")
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck
			var locked string
			if err := tx.QueryRow(ctx, "SELECT id FROM sessions WHERE id = $1 FOR UPDATE", sess.ID).Scan(&locked); err != nil {
				t.Fatal(err)
			}
			in := RenewInput{
				OldHash: oldHash, NewHash: []byte("new"), UserID: "ALICE", AuthTime: time.Now(),
				Amr: []string{"pwd"}, LoginMethod: "password",
			}
			errCh := make(chan error, 1)
			go func() { errCh <- c.run(ctx, s, in) }()
			waitLockWaiters(t, pool, 1)
			if _, err := tx.Exec(ctx, "UPDATE sessions SET ended_at = now() WHERE id = $1", sess.ID); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("in-flight write after logout = %v, want pgx.ErrNoRows", err)
			}
		})
	}
}

// The overview and ending all of a User's Sessions only read unended
// Sessions: ended rows are history, kept 30 days for the console's list.
// Unended lapsed Sessions are still read, for Go to judge not live.
func TestEndedSessionsNotSelectedForLapsesOrStates(t *testing.T) {
	pool, keyring := setup(t)
	ctx := context.Background()
	q := sqlc.New(pool)
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: "ALICE", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	s := New(pool, keyring)
	create := func(hash string) string {
		sess, err := s.CreateSession(ctx, []byte(hash), "polaris-console", "ALICE", time.Now(), []string{"pwd"}, "password")
		if err != nil {
			t.Fatal(err)
		}
		return sess.ID
	}
	active := create("active")
	lapsed := create("lapsed")
	if _, err := pool.Exec(ctx, "UPDATE sessions SET lapses_at = now() - interval '1 day' WHERE id = $1", lapsed); err != nil {
		t.Fatal(err)
	}
	ended := create("ended")
	if _, err := pool.Exec(ctx, "UPDATE sessions SET ended_at = now() WHERE id = $1", ended); err != nil {
		t.Fatal(err)
	}
	states, err := q.SessionStatesForUser(ctx, "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 2 {
		t.Errorf("SessionStatesForUser returned %d rows, want the 2 unended", len(states))
	}
	seen := map[string]bool{}
	for _, r := range states {
		seen[r.ID] = true
		if r.ID == ended {
			t.Errorf("ended Session in SessionStatesForUser")
		}
	}
	if !seen[active] || !seen[lapsed] {
		t.Errorf("SessionStatesForUser = %v, want active and lapsed", seen)
	}
	lapses, err := q.SessionLapses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(lapses) != 2 {
		t.Errorf("SessionLapses returned %d rows, want the 2 unended", len(lapses))
	}
}
