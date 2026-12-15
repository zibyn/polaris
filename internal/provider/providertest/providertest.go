// Package providertest runs an OpenID Provider in the test's process,
// standing in for an upstream such as Google.
package providertest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	oidcop "github.com/zibyn/polaris/internal/oidc/provider"
)

// Upstream signs whoever the browser is in as Sub, with no questions asked.
// Set its fields between requests.
type Upstream struct {
	Issuer string
	Sub    string
	// AuthTime, when set, is the id_token's auth_time (Unix seconds).
	AuthTime int64
	// Last is what the latest authorization request asked for.
	Last goidc.AuthorizationParameters
}

// Start runs an Upstream with the client "upstream" (secret "shh") that may
// redirect to redirectURI.
func Start(t *testing.T, redirectURI string) *Upstream {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	up := &Upstream{Issuer: "http://" + ts.Listener.Addr().String(), Sub: "google-user-1"}
	store := newMemoryStore()
	store.clients["upstream"] = &goidc.Client{ID: "upstream", Secret: "shh", ClientMeta: goidc.ClientMeta{
		RedirectURIs: []string{redirectURI}, TokenAuthnMethod: goidc.AuthnMethodSecretBasic,
		GrantTypes: []goidc.GrantType{goidc.GrantAuthorizationCode}, ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode},
		ScopeIDs: "openid",
	}}
	op, err := oidcop.New(oidcop.Config{
		Issuer: up.Issuer,
		JWKS: func(context.Context) (goidc.JSONWebKeySet, error) {
			return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{{Key: key, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}, nil
		},
		IDTokenAlgs:          []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		GrantManager:         store,
		ClientManager:        store,
		AuthManager:          store,
		RefreshTokenManager:  store,
		LogoutManager:        store,
		Scopes:               []goidc.Scope{goidc.ScopeOpenID},
		AuthnMethods:         []goidc.AuthnMethod{goidc.AuthnMethodSecretBasic},
		PKCEChallengeMethods: []goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256},
		PKCERequired:         true,
		AuthPolicies: []goidc.AuthnPolicy{goidc.NewPolicy("anyone",
			func(*http.Request, *goidc.AuthnSession, *goidc.Client) bool { return true },
			func(_ http.ResponseWriter, _ *http.Request, as *goidc.AuthnSession, _ *goidc.Client) (goidc.Status, error) {
				up.Last = as.AuthorizationParameters
				as.Subject, as.GrantedScopes = up.Sub, as.Scopes
				return goidc.StatusSuccess, nil
			})},
		IDTokenClaims: func(context.Context, *goidc.Grant) map[string]any {
			if up.AuthTime == 0 {
				return map[string]any{}
			}
			return map[string]any{goidc.ClaimAuthTime: up.AuthTime}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = op.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return up
}

// memoryStore implements the provider's storage interfaces for the test
// upstream.
type memoryStore struct {
	mu       sync.Mutex
	clients  map[string]*goidc.Client
	sessions map[string]*goidc.AuthnSession
	grants   map[string]*goidc.Grant
	logouts  map[string]*goidc.LogoutSession
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		clients:  map[string]*goidc.Client{},
		sessions: map[string]*goidc.AuthnSession{},
		grants:   map[string]*goidc.Grant{},
		logouts:  map[string]*goidc.LogoutSession{},
	}
}

func (m *memoryStore) SaveSession(_ context.Context, s *goidc.AuthnSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}
func (m *memoryStore) Session(_ context.Context, id string) (*goidc.AuthnSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		return s, nil
	}
	return nil, goidc.ErrNotFound
}
func (m *memoryStore) GrantByAuthCode(_ context.Context, code string) (*goidc.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.grants {
		if g.AuthCode == code {
			return g, nil
		}
	}
	return nil, goidc.ErrNotFound
}
func (m *memoryStore) SaveGrant(_ context.Context, g *goidc.Grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.grants[g.ID] = g
	return nil
}
func (m *memoryStore) Grant(_ context.Context, id string) (*goidc.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.grants[id]; ok {
		return g, nil
	}
	return nil, goidc.ErrNotFound
}
func (m *memoryStore) GrantByRefreshToken(_ context.Context, token string) (*goidc.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.grants {
		if g.RefreshToken == token {
			return g, nil
		}
	}
	return nil, goidc.ErrNotFound
}
func (m *memoryStore) Client(_ context.Context, id string) (*goidc.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[id]; ok {
		return c, nil
	}
	return nil, goidc.ErrNotFound
}
func (m *memoryStore) SaveLogoutSession(_ context.Context, s *goidc.LogoutSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logouts[s.ID] = s
	return nil
}
func (m *memoryStore) LogoutSession(_ context.Context, id string) (*goidc.LogoutSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.logouts[id]; ok {
		return s, nil
	}
	return nil, goidc.ErrNotFound
}
