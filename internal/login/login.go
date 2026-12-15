// Package login serves the hosted pages a browser signs in through: the OIDC
// provider with its login page, browser Sessions, and the first-start setup
// page. The direct auth API Apps sign in through lives in the direct
// subpackage.
package login

import (
	"context"
	"embed"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/brand"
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

//go:embed pages.html altcha challenge.openapi.json passkey.js
var pagesFS embed.FS

const (
	sessionCookie = "__Host-session"

	// A flow.Pending, set instead of a grant while a User past the first
	// factor still has a step to take (NextStep).
	storePending = "pending"
	// The challenge of the login's Passkey options, renewed each time the
	// first step renders; what a replayed assertion fails against.
	storePasskeyChallenge = "passkey_challenge"
	// Set, to the User a Provider just signed in, by the Provider's
	// callback before it sends the browser back to the login.
	storeFederated = "federated_sub"
	// The login method the User passed the first factor with (ADR 0027),
	// kept with federated_sub until the Session starts.
	storeMethod = "login_method"
	// Set with pending or federated_sub: the hash of the binder of the
	// browser the login is for.
	storeBinder = "binder"
	// The Identifier a code was sent to in this login. 重新获取 sends to it
	// again without a new PoW: the value is fixed, and the per-Identifier
	// send limits still apply.
	storeCodeSent = "code_sent"
)

type Service struct {
	issuer string
	q      *sqlc.Queries
	ids    *identity.Store
	// secondFactor is the shared 第二步验证 step (twofactor.Step).
	secondFactor *twofactor.Step
	codes        *otp.Service
	pow          *pow.PoW
	op           *oidcop.Provider
	store        *oidcstore.Store
	providers    *provider.Store
	passkeys     *passkey.Store
	profiles     *profile.Store
	origin       *http.CrossOriginProtection
	flow         *flow.Flow
}

// Deps are the shared dependencies the login service is built from.
type Deps struct {
	Pool      *pgxpool.Pool
	Keys      *oidcstore.Keys
	OIDC      *oidcstore.Store
	IDs       *identity.Store
	TwoFactor *twofactor.Store
	Codes     *otp.Service
	PoW       *pow.PoW
	Providers *provider.Store
	Passkeys  *passkey.Store
	Profiles  *profile.Store
}

// New builds the provider and points the redirect URIs of the console and
// the account center at issuer, which only the running instance knows.
func New(ctx context.Context, issuer string, d Deps) (*Service, error) {
	for client, path := range map[string]string{identity.ConsoleClientID: "/console", identity.AccountClientID: "/account"} {
		if err := sqlc.New(d.Pool).SetRedirectURIs(ctx, sqlc.SetRedirectURIsParams{
			ClientID:               client,
			RedirectUris:           []string{issuer + path + "/callback"},
			PostLogoutRedirectUris: []string{issuer + path},
		}); err != nil {
			return nil, err
		}
	}
	s := &Service{
		issuer:    issuer,
		q:         sqlc.New(d.Pool),
		ids:       d.IDs,
		codes:     d.Codes,
		pow:       d.PoW,
		providers: d.Providers,
		passkeys:  d.Passkeys,
		profiles:  d.Profiles,
		origin:    http.NewCrossOriginProtection(),
	}
	s.secondFactor = twofactor.NewStep(d.TwoFactor, s.ids, s.codes, s.passkeys)
	s.flow = flow.New(s.q, s.ids, d.TwoFactor, s.providers)
	if err := s.configureOIDC(issuer, d); err != nil {
		return nil, err
	}
	return s, nil
}

// OIDCProvider is the shared OIDC/OAuth provider the direct auth API issues
// authorization codes through.
func (s *Service) OIDCProvider() *oidcop.Provider { return s.op }

// Register adds the OIDC endpoints, the direct API's OpenAPI document, the
// avatars and the setup page to mux.
func (s *Service) Register(mux *http.ServeMux) {
	s.op.RegisterRoutes(mux, clientCredentialsRules, withDevice, withGrantType, s.cors) // cors outermost: rejected requests get it too
	for path := range corsMethods {
		mux.Handle("OPTIONS "+path, s.cors(http.HandlerFunc(preflight)))
	}
	mux.HandleFunc("GET /altcha/challenge", s.pow.ServeChallenge)
	mux.HandleFunc("GET /altcha/altcha.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		http.ServeFileFS(w, r, pagesFS, "altcha/altcha.js")
	})
	mux.HandleFunc("GET /login/passkey.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		http.ServeFileFS(w, r, pagesFS, "passkey.js")
	})
	s.profiles.Register(mux)
	brand.Serve(mux, s.q)
	mux.HandleFunc("GET /v1/auth/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, pagesFS, "challenge.openapi.json")
	})
	mux.HandleFunc("GET /login/providers/{id}/callback", s.providerCallback)
	mux.HandleFunc("POST /login/providers/{id}/callback", s.providerCallback)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setup)
	mux.HandleFunc("GET /invite", s.invitePage)
	mux.HandleFunc("POST /invite", s.acceptInvite)
}

// clientCredentialsRules applies ADR 0015 to a client_credentials request:
// its scope is ignored (the token is for the Application's default API and
// grants nothing else), and the secret goes in the Authorization header, not
// the body — an M2M Application authenticates with client_secret_basic, or
// private_key_jwt once switched (ADR 0023), never client_secret_post.
// Only an m2m Application may use the grant, so the grant type alone
// identifies such a request, wherever the token endpoint ends up mounted.
