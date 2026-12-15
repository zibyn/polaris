// Package direct serves the direct auth API Apps sign in through and manage
// their User's account and 用户资料 with: the authorization challenge, terms,
// account deletion and 用户资料. It shares the OIDC/OAuth provider and the
// auth flow rules with the hosted login, but not its Service.
package direct

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	oidcop "github.com/zibyn/polaris/internal/oidc/provider"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/otp"
	"github.com/zibyn/polaris/internal/passkey"
	"github.com/zibyn/polaris/internal/pow"
	"github.com/zibyn/polaris/internal/profile"
	"github.com/zibyn/polaris/internal/provider"
	"github.com/zibyn/polaris/internal/twofactor"
)

const (
	// ChallengePath is the direct auth API's authorization challenge endpoint
	// (OAuth 2.0 for First-Party Applications, draft -04; ADR 0002).
	ChallengePath = "/v1/auth/challenge"
	TermsPath     = "/v1/auth/terms"
	// DeletePath is the direct auth API's account deletion, for Apps.
	DeletePath = "/v1/auth/delete"
	// ProfilePath is the direct auth API's 用户资料, for Apps: PATCH changes
	// the fields it names; PUT and DELETE on ProfilePath + "/avatar" upload and remove the
	// avatar.
	ProfilePath = "/v1/auth/profile"
)

// Service is the direct auth API.
type Service struct {
	issuer    string
	q         *sqlc.Queries
	keys      *oidcstore.Keys
	ids       *identity.Store
	codes     *otp.Service
	pow       *pow.PoW
	op        *oidcop.Provider
	store     *oidcstore.Store
	providers *provider.Store
	passkeys  *passkey.Store
	profiles  *profile.Store
	// secondFactor is the shared 第二步验证 step (twofactor.Step).
	secondFactor *twofactor.Step
	flow         *flow.Flow
}

// Deps are the shared dependencies the direct auth API is built from.
type Deps struct {
	Pool      *pgxpool.Pool
	Keys      *oidcstore.Keys
	OIDC      *oidcstore.Store
	Provider  *oidcop.Provider
	IDs       *identity.Store
	TwoFactor *twofactor.Store
	Codes     *otp.Service
	PoW       *pow.PoW
	Providers *provider.Store
	Passkeys  *passkey.Store
	Profiles  *profile.Store
}

func New(issuer string, d Deps) *Service {
	q := sqlc.New(d.Pool)
	return &Service{
		issuer:       issuer,
		q:            q,
		keys:         d.Keys,
		ids:          d.IDs,
		codes:        d.Codes,
		pow:          d.PoW,
		op:           d.Provider,
		store:        d.OIDC,
		providers:    d.Providers,
		passkeys:     d.Passkeys,
		profiles:     d.Profiles,
		secondFactor: twofactor.NewStep(d.TwoFactor, d.IDs, d.Codes, d.Passkeys),
		flow:         flow.New(q, d.IDs, d.TwoFactor, d.Providers),
	}
}

// Register adds the direct auth API to mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+ChallengePath, s.challenge)
	mux.HandleFunc("GET "+TermsPath, s.terms)
	mux.HandleFunc("POST "+DeletePath, s.deleteAccount)
	mux.HandleFunc("PATCH "+ProfilePath, s.setProfile)
	mux.HandleFunc("PUT "+ProfilePath+"/avatar", s.setAvatar)
	mux.HandleFunc("DELETE "+ProfilePath+"/avatar", s.removeAvatar)
}

// apiError is an OAuth error response: a JSON error (RFC 6749 §5.2, as the
// challenge draft extends it), or, with bearer set, an RFC 6750 Bearer
// challenge with no body.
type apiError struct {
	status      int
	bearer      string
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	AuthSession string `json:"auth_session,omitempty"`
	// Next names the step an insufficient_authorization asks for (ADR 0010).
	Next string `json:"next,omitempty"`
	// Methods are the ways to take a two_factor step.
	Methods []string `json:"methods,omitempty"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Description }

// writeError renders err the one way the direct auth API answers errors:
// RFC 6750 for a Bearer challenge, the JSON error otherwise.
func writeError(w http.ResponseWriter, e *apiError) {
	if e.bearer != "" {
		w.Header().Set("WWW-Authenticate", e.bearer)
		w.WriteHeader(e.status)
		return
	}
	writeJSON(w, e.status, e)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// caller is the User a direct auth API request comes from, the Session it
// comes from and when they last authenticated in it.
type caller struct {
	sub, session string
	authTime     time.Time
}

// caller checks an App's access token for any audience and the Session it
// was issued in; delete account and profile both validate here.
func (s *Service) caller(ctx context.Context, header string) (caller, error) {
	tok, err := s.keys.Verify(ctx, s.issuer, "", header)
	if err != nil {
		return caller{}, err
	}
	sess, err := s.q.AccountSession(ctx, sqlc.AccountSessionParams{ID: tok.SessionID, UserID: tok.Subject})
	if errors.Is(err, pgx.ErrNoRows) {
		return caller{}, oidcstore.ErrToken
	} else if err != nil {
		return caller{}, err
	}
	if !oidcstore.SessionLive(sess.EndedAt, sess.LapsesAt.Time, sess.Now.Time) {
		return caller{}, oidcstore.ErrToken
	}
	return caller{sub: tok.Subject, session: tok.SessionID, authTime: sess.AuthTime.Time}, nil
}

// authenticate validates the request's access token and renders the RFC 6750
// answer when it cannot.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (caller, bool) {
	c, err := s.caller(r.Context(), r.Header.Get("Authorization"))
	switch {
	case err == nil:
		return c, true
	case errors.Is(err, oidcstore.ErrToken):
		writeError(w, &apiError{status: http.StatusUnauthorized, bearer: `Bearer error="invalid_token"`})
	default:
		slog.Error("direct auth", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
	}
	return caller{}, false
}
