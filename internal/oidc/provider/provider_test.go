package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/storage"
)

func baseConfig() Config {
	manager := storage.NewManager(100)
	return Config{
		Issuer:              "https://example.com",
		JWKS:                func(context.Context) (goidc.JSONWebKeySet, error) { return goidc.JSONWebKeySet{}, nil },
		IDTokenAlgs:         []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		GrantManager:        manager,
		ClientManager:       manager,
		AuthManager:         manager,
		RefreshTokenManager: manager,
		LogoutManager:       manager,
	}
}

func TestNew(t *testing.T) {
	issuer := "https://example.com"

	t.Run("defaults", func(t *testing.T) {
		cfg := baseConfig()
		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}

		want := oidc.Configuration{
			Host:                     issuer,
			Scopes:                   []goidc.Scope{goidc.ScopeOpenID},
			ClaimTypes:               []goidc.ClaimType{goidc.ClaimTypeNormal},
			SubIdentifierTypeDefault: goidc.SubIdentifierPublic,
			SubIdentifierTypes:       []goidc.SubIdentifierType{goidc.SubIdentifierPublic},
			JWKSEndpoint:             defaultEndpointJSONWebKeySet,
			TokenEndpoint:            defaultEndpointToken,
			AuthorizationEndpoint:    defaultEndpointAuthorize,
			UserInfoEndpoint:         defaultEndpointUserInfo,
			AuthnMethods:             []goidc.AuthnMethod{goidc.AuthnMethodSecretPost},
			IDTokenDefaultSigAlg:     goidc.SigAlgRS256,
			IDTokenSigAlgs:           []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
			IDTokenLifetimeSecs:      defaultIDTokenLifetimeSecs,
			JWTLifetimeSecs:          defaultJWTLifetimeSecs,
			GrantTypes:               []goidc.GrantType{goidc.GrantAuthorizationCode, goidc.GrantRefreshToken},
			ResponseTypes:            []goidc.ResponseType{goidc.ResponseTypeCode},
			ResponseModes:            []goidc.ResponseMode{goidc.ResponseModeQuery, goidc.ResponseModeFragment},
			LogoutEnabled:            true,
			LogoutEndpoint:           defaultEndpointEndSession,
			LogoutSessionTimeoutSecs: defaultLogoutSessionTimeoutSecs,
			AuthTimeoutSecs:          defaultAuthnSessionTimeoutSecs,
			AuthCodeLifetimeSecs:     defaultAuthorizationCodeLifetimeSecs,
		}
		if diff := cmp.Diff(
			op.config,
			want,
			cmpopts.IgnoreFields(oidc.Configuration{}, "GrantManager", "ClientManager", "AuthManager", "RefreshTokenManager", "LogoutManager",
				"JWKSFunc", "AuthSessionIDFunc", "AuthCodeFunc", "LogoutSessionIDFunc", "GrantIDFunc", "JWTIDFunc", "RefreshTokenFunc", "HTTPClientFunc", "ConsumeJTIFunc",
				"TokenRevocationIsClientAllowedFunc", "HandleErrorFunc", "HandleGrantFunc", "HandleTokenFunc", "IDTokenClaimsFunc",
				"UserInfoClaimsFunc", "TokenClaimsFunc", "PairwiseSubjectFunc", "TokenOptionsFunc", "VerifyClientSecretFunc",
				"HandleDefaultPostLogoutFunc"),
			cmpopts.IgnoreFields(goidc.Scope{}, "Matches"),
		); diff != "" {
			t.Error(diff)
		}
	})

	t.Run("full config", func(t *testing.T) {
		cfg := baseConfig()
		cfg.Scopes = []goidc.Scope{goidc.ScopeOpenID, goidc.ScopeEmail}
		cfg.Claims = []string{goidc.ClaimEmail}
		cfg.ACRs = []goidc.ACR{"0"}
		cfg.DisplayValues = []goidc.DisplayValue{goidc.DisplayValuePage}
		cfg.SubjectIdentifierTypes = []goidc.SubIdentifierType{goidc.SubIdentifierPublic, goidc.SubIdentifierPairwise}
		cfg.PairwiseSubjectFunc = func(_ context.Context, sub string, _ *goidc.Client) string { return "pairwise-" + sub }
		cfg.AuthnMethods = []goidc.AuthnMethod{goidc.AuthnMethodNone, goidc.AuthnMethodSecretBasic, goidc.AuthnMethodSecretPost, goidc.AuthnMethodPrivateKeyJWT}
		cfg.PrivateKeyJWTSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgRS256, goidc.SigAlgES256}
		cfg.PKCEChallengeMethods = []goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256}
		cfg.PKCERequired = true
		cfg.IssuerResponseParam = true
		cfg.ClaimsParameter = true
		cfg.FormPostResponseMode = true
		cfg.AuthorizationChallengeEndpoint = "/challenge"
		cfg.ClientCredentialsGrant = true
		cfg.RefreshTokenRotation = true
		cfg.TokenRevocation = true
		cfg.UserInfoSignatureAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgPS256, goidc.SigAlgNone}
		cfg.BackChannelLogout = true

		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c := op.config
		if !c.PKCEEnabled || c.PKCEDefaultChallengeMethod != goidc.CodeChallengeMethodSHA256 || !c.PKCERequired {
			t.Errorf("PKCE config = %+v", c)
		}
		if c.UserInfoDefaultSigAlg != goidc.SigAlgPS256 {
			t.Errorf("UserInfoDefaultSigAlg = %s, want PS256", c.UserInfoDefaultSigAlg)
		}
		if c.SubIdentifierTypeDefault != goidc.SubIdentifierPublic {
			t.Errorf("SubIdentifierTypeDefault = %s", c.SubIdentifierTypeDefault)
		}
		if !c.IssuerRespParamEnabled || !c.ClaimsParamEnabled || !c.TokenRevocationEnabled || !c.RefreshTokenRotationEnabled {
			t.Errorf("feature flags not copied: %+v", c)
		}
		if !c.BackChannelLogoutEnabled || c.AuthorizationChallengeEndpoint != "/challenge" {
			t.Errorf("discovery features not copied: %+v", c)
		}
		if len(c.GrantTypes) != 3 || c.GrantTypes[2] != goidc.GrantClientCredentials {
			t.Errorf("GrantTypes = %v", c.GrantTypes)
		}
		if len(c.ResponseModes) != 3 || c.ResponseModes[2] != goidc.ResponseModeFormPost {
			t.Errorf("ResponseModes = %v", c.ResponseModes)
		}
		if c.TokenRevocationIsClientAllowedFunc == nil {
			t.Error("TokenRevocationIsClientAllowedFunc is nil")
		}
	})

	t.Run("openid scope appended", func(t *testing.T) {
		cfg := baseConfig()
		cfg.Scopes = []goidc.Scope{goidc.ScopeEmail}
		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(op.config.Scopes) != 2 || op.config.Scopes[1].ID != goidc.ScopeOpenID.ID {
			t.Errorf("Scopes = %v", op.config.Scopes)
		}
	})

	t.Run("configured JWT lifetime", func(t *testing.T) {
		cfg := baseConfig()
		cfg.JWTLifetimeSecs = 300
		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if op.config.JWTLifetimeSecs != 300 {
			t.Errorf("JWTLifetimeSecs = %d, want 300", op.config.JWTLifetimeSecs)
		}
	})
}

func TestDefaultHTTPClientFuncDoesNotFollowRedirects(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected = true
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer source.Close()

	resp, err := defaultHTTPClientFunc(context.Background()).Get(source.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	if redirected {
		t.Fatal("default HTTP client followed redirect")
	}
}

func TestNew_ValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name:    "missing issuer",
			mutate:  func(c *Config) { c.Issuer = "" },
			wantErr: "issuer cannot be empty",
		},
		{
			name:    "missing jwks",
			mutate:  func(c *Config) { c.JWKS = nil },
			wantErr: "the jwks function cannot be empty",
		},
		{
			name:    "missing id token algs",
			mutate:  func(c *Config) { c.IDTokenAlgs = nil },
			wantErr: "at least one ID token signature algorithm must be provided",
		},
		{
			name:    "missing grant manager",
			mutate:  func(c *Config) { c.GrantManager = nil },
			wantErr: "the grant manager is required",
		},
		{
			name:    "missing client manager",
			mutate:  func(c *Config) { c.ClientManager = nil },
			wantErr: "the client manager is required",
		},
		{
			name:    "missing auth manager",
			mutate:  func(c *Config) { c.AuthManager = nil },
			wantErr: "the auth manager is required",
		},
		{
			name:    "missing refresh token manager",
			mutate:  func(c *Config) { c.RefreshTokenManager = nil },
			wantErr: "the refresh token manager is required",
		},
		{
			name:    "missing logout manager",
			mutate:  func(c *Config) { c.LogoutManager = nil },
			wantErr: "the logout manager is required",
		},
		{
			name:    "pairwise without func",
			mutate:  func(c *Config) { c.SubjectIdentifierTypes = []goidc.SubIdentifierType{goidc.SubIdentifierPairwise} },
			wantErr: "a pairwise subject function is required when pairwise subject identifier type is enabled",
		},
		{
			name: "private key jwt without algs",
			mutate: func(c *Config) {
				c.AuthnMethods = []goidc.AuthnMethod{goidc.AuthnMethodPrivateKeyJWT}
			},
			wantErr: "at least one signature algorithm is required for private_key_jwt",
		},
		{
			name: "pkce required without methods",
			mutate: func(c *Config) {
				c.PKCERequired = true
			},
			wantErr: "at least one code challenge method is required for PKCE",
		},
		{
			name: "empty userinfo signature algorithms",
			mutate: func(c *Config) {
				c.UserInfoSignatureAlgs = []goidc.SignatureAlgorithm{}
			},
			wantErr: "userinfo signature algorithms cannot be empty",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := baseConfig()
			test.mutate(&cfg)
			_, err := New(cfg)
			if err == nil {
				t.Fatal("New() error = nil, want non-nil")
			}
			if got := err.Error(); got != test.wantErr {
				t.Fatalf("New() error = %q, want %q", got, test.wantErr)
			}
		})
	}
}
