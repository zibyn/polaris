package oidctest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/joseutil"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/storage"
)

var (
	Scope1 = goidc.NewScope("scope1")
	Scope2 = goidc.NewScope("scope2")
)

func PointerOf[T any](v T) *T { return &v }

func NewClient(tb testing.TB) (client *goidc.Client, secret string) {
	tb.Helper()

	secret = "test_secret"
	client = &goidc.Client{
		ID:     "test_client",
		Secret: "test_secret",
		ClientMeta: goidc.ClientMeta{
			TokenAuthnMethod: goidc.AuthnMethodSecretPost,
			RedirectURIs:     []string{"https://example.com/callback"},
			ScopeIDs:         fmt.Sprintf("%s %s %s", Scope1.ID, Scope2.ID, goidc.ScopeOpenID.ID),
			GrantTypes: []goidc.GrantType{
				goidc.GrantAuthorizationCode,
				goidc.GrantRefreshToken,
				goidc.GrantClientCredentials,
			},
			ResponseTypes: []goidc.ResponseType{
				goidc.ResponseTypeCode,
			},
		},
	}

	return client, secret
}

func NewContext(tb testing.TB) oidc.Context {
	tb.Helper()

	keyID := "test_server_key"
	jwk := PrivatePS256JWK(tb, keyID, goidc.KeyUsageSignature)
	manager := storage.NewManager(100)

	config := &oidc.Configuration{
		Host:         "https://example.com",
		GrantManager: manager,
		Scopes:       []goidc.Scope{goidc.ScopeOpenID, Scope1, Scope2},
		JWKSFunc: func(ctx context.Context) (goidc.JSONWebKeySet, error) {
			return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{jwk}}, nil
		},
		GrantTypes: []goidc.GrantType{
			goidc.GrantAuthorizationCode,
			goidc.GrantClientCredentials,
			goidc.GrantRefreshToken,
		},
		ResponseTypes: []goidc.ResponseType{
			goidc.ResponseTypeCode,
		},
		ResponseModes: []goidc.ResponseMode{
			goidc.ResponseModeQuery,
			goidc.ResponseModeFragment,
			goidc.ResponseModeFormPost,
		},
		RefreshTokenFunc: func(context.Context) string {
			return rand.Text()
		},
		TokenOptionsFunc: func(
			_ context.Context,
			_ *goidc.Grant,
			_ *goidc.Client,
		) goidc.TokenOptions {
			return goidc.TokenOptions{
				JWTSigAlg:    goidc.SignatureAlgorithm(jwk.Algorithm),
				LifetimeSecs: 60,
			}
		},
		VerifyClientSecretFunc: func(_ context.Context, stored, presented string) error {
			if subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) != 1 {
				return errors.New("invalid client secret")
			}
			return nil
		},
		ConsumeJTIFunc: func(context.Context, string) error {
			return nil
		},
		TokenRevocationIsClientAllowedFunc: func(context.Context, *goidc.Client) bool {
			return false
		},
		HandleErrorFunc: func(context.Context, error) {},
		HandleGrantFunc: func(context.Context, goidc.GrantType, *goidc.Grant) error {
			return nil
		},
		HandleTokenFunc: func(context.Context, *goidc.Token, *goidc.Grant) error {
			return nil
		},
		IDTokenClaimsFunc: func(context.Context, *goidc.Grant) map[string]any {
			return nil
		},
		UserInfoClaimsFunc: func(context.Context, *goidc.Grant) map[string]any {
			return nil
		},
		TokenClaimsFunc: func(context.Context, *goidc.Token, *goidc.Grant) map[string]any {
			return nil
		},
		PairwiseSubjectFunc: func(_ context.Context, sub string, _ *goidc.Client) string {
			return sub
		},
		AuthTimeoutSecs: 60,
		AuthnMethods: []goidc.AuthnMethod{
			goidc.AuthnMethodNone,
			goidc.AuthnMethodSecretPost,
			goidc.AuthnMethodSecretBasic,
			goidc.AuthnMethodPrivateKeyJWT,
		},
		UserInfoDefaultSigAlg: goidc.SignatureAlgorithm(jwk.Algorithm),
		UserInfoSigAlgs:       []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(jwk.Algorithm)},
		IDTokenDefaultSigAlg:  goidc.SignatureAlgorithm(jwk.Algorithm),
		IDTokenSigAlgs:        []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(jwk.Algorithm)},
		JWKSEndpoint:          "/jwks",
		TokenEndpoint:         "/token",
		AuthorizationEndpoint: "/authorize",
		UserInfoEndpoint:      "/userinfo",
		JWTLifetimeSecs:       600,
		GrantIDFunc: func(context.Context) string {
			return rand.Text()
		},
		JWTIDFunc: func(context.Context) string {
			return rand.Text()
		},
		IDTokenLifetimeSecs:      60,
		SubIdentifierTypeDefault: goidc.SubIdentifierPublic,
		SubIdentifierTypes: []goidc.SubIdentifierType{
			goidc.SubIdentifierPublic,
		},
		HTTPClientFunc: func(_ context.Context) *http.Client {
			return &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
				},
			}
		},
	}

	ctx := oidc.NewHTTPContext(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/auth", nil),
		config,
	)

	return ctx
}

func PrivateJWKS(tb testing.TB, ctx oidc.Context) goidc.JSONWebKeySet {
	tb.Helper()

	jwks, err := ctx.JWKS()
	if err != nil {
		tb.Fatal(err)
	}
	return jwks
}

func Manager(tb testing.TB, ctx oidc.Context) *storage.Manager {
	tb.Helper()
	m, _ := ctx.GrantManager.(*storage.Manager)
	return m
}

func AuthnSessions(tb testing.TB, ctx oidc.Context) []*goidc.AuthnSession {
	tb.Helper()

	m := Manager(tb, ctx)
	sessions := make([]*goidc.AuthnSession, 0, len(m.Sessions))
	for _, s := range m.Sessions {
		sessions = append(sessions, s)
	}

	return sessions
}

func Grants(t *testing.T, ctx oidc.Context) []*goidc.Grant {
	t.Helper()

	m := Manager(t, ctx)
	grants := make([]*goidc.Grant, 0, len(m.Grants))
	for _, g := range m.Grants {
		grants = append(grants, g)
	}

	return grants
}

func Clients(t *testing.T, ctx oidc.Context) []*goidc.Client {
	t.Helper()

	m := Manager(t, ctx)
	clients := make([]*goidc.Client, 0, len(m.Clients))
	for _, c := range m.Clients {
		clients = append(clients, c)
	}

	return clients
}

func PrivateRS256JWK(t *testing.T, keyID string, usage goidc.KeyUsage) goidc.JSONWebKey {
	t.Helper()
	return privateRSAJWK(t, keyID, string(goidc.SigAlgRS256), usage)
}

func PrivatePS256JWK(tb testing.TB, keyID string, usage goidc.KeyUsage) goidc.JSONWebKey {
	tb.Helper()
	return privateRSAJWK(tb, keyID, string(goidc.SigAlgPS256), usage)
}

func privateRSAJWK(tb testing.TB, keyID string, alg string, usage goidc.KeyUsage) goidc.JSONWebKey {
	tb.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("could not generated PS256 JWK: %v", err)
	}
	return goidc.JSONWebKey{
		Key:       privateKey,
		KeyID:     keyID,
		Algorithm: alg,
		Use:       string(usage),
	}
}

func SafeClaims(jws string, jwk goidc.JSONWebKey) (map[string]any, error) {
	parsedToken, err := jwt.ParseSigned(jws, []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(jwk.Algorithm)})
	if err != nil {
		return nil, err
	}

	var claims map[string]any
	err = parsedToken.Claims(jwk.Public().Key, &claims)
	if err != nil {
		return nil, err
	}

	return claims, nil
}

func UnsafeClaims(jws string, algs ...goidc.SignatureAlgorithm) (map[string]any, error) {
	parsedToken, err := jwt.ParseSigned(jws, algs)
	if err != nil {
		return nil, err
	}

	var claims map[string]any
	err = parsedToken.UnsafeClaimsWithoutVerification(&claims)
	if err != nil {
		return nil, err
	}

	return claims, nil
}

func Sign(tb testing.TB, claims map[string]any, jwk goidc.JSONWebKey) string {
	tb.Helper()
	return SignWithOptions(tb, claims, jwk, nil)
}

func SignWithOptions(tb testing.TB, claims map[string]any, jwk goidc.JSONWebKey, opts *jose.SignerOptions) string {
	tb.Helper()
	jws, _ := joseutil.Sign(claims, jose.SigningKey{Algorithm: goidc.SignatureAlgorithm(jwk.Algorithm), Key: jwk}, opts)
	return jws
}
