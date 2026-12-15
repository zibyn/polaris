package login

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/oidcstore"
)

// sessionKeepDays is how long an ended or lapsed Session is kept, with its
// last IP and User-Agent (docs/spec/security-compliance.md).
const sessionKeepDays = 30

// DeleteOldSessions removes Sessions ended or lapsed sessionKeepDays ago; run
// by the hourly cleanup.
func DeleteOldSessions(ctx context.Context, pool *pgxpool.Pool) error {
	return sqlc.New(pool).DeleteOldSessions(ctx, sessionKeepDays)
}

// session returns the browser's live Session, sliding its idle timeout, or
// nil if there is none.
func (s *Service) session(w http.ResponseWriter, r *http.Request) (*sqlc.TouchSessionRow, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, nil //nolint:nilerr // no cookie, no Session
	}
	ip, ua := oidcstore.Device(flow.DeviceContext(r))
	sess, err := s.store.TouchSession(r.Context(), flow.Hash(cookie.Value), ip, ua)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	setSessionCookie(w, cookie.Value, int(sess.IdleSecs))
	return &sess, nil
}

// newSession signs sub in on this browser, for clientID, and returns the
// Session id. The same User keeps their Session (and the refresh tokens
// under it) with a fresh cookie; another User's Session ends: a browser
// holds one User. The Session renewed takes the new login method.
func (s *Service) newSession(w http.ResponseWriter, r *http.Request, clientID, sub string, authTime time.Time, amr []string, method string) (string, error) {
	token := rand.Text()
	ip, ua := oidcstore.Device(flow.DeviceContext(r))
	if old, err := r.Cookie(sessionCookie); err == nil {
		sess, err := s.store.RenewSession(r.Context(), oidcstore.RenewInput{
			OldHash: flow.Hash(old.Value), NewHash: flow.Hash(token), UserID: sub,
			AuthTime: authTime, Amr: amr, LoginMethod: method, Ip: ip, UserAgent: ua,
		})
		if err == nil {
			setSessionCookie(w, token, int(sess.IdleSecs))
			return sess.ID, s.ids.LoginSucceeded(r.Context(), identity.AttemptFrom(r, clientID), sub, amr)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
		if err := s.store.EndBrowserSession(r.Context(), flow.Hash(old.Value), rand.Text(), "logout", 0); err != nil {
			return "", err
		}
	}
	sess, err := s.store.CreateSession(flow.DeviceContext(r), flow.Hash(token), clientID, sub, authTime, amr, method)
	if err != nil {
		return "", err
	}
	setSessionCookie(w, token, int(sess.IdleSecs))
	return sess.ID, s.ids.LoginSucceeded(r.Context(), identity.AttemptFrom(r, clientID), sub, amr)
}

// setSessionCookie keeps the cookie as long as the Session's idle timeout;
// maxAge -1 deletes it.
func setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
