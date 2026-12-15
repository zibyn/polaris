package client_test

import (
	"context"
	"errors"
	"testing"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidctest"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

func TestAuthenticated(t *testing.T) {
	tests := []struct {
		name         string
		authnCtx     client.AuthnContext
		setup        func(*testing.T) (oidc.Context, func(*testing.T))
		wantClientID string
		wantErr      goidc.ErrorCode
	}{
		{
			name: "client not found",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				ctx.Request.PostForm = map[string][]string{"client_id": {"random_client_id"}}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "none authn",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodNone,
					},
				}
				ctx.Request.PostForm = map[string][]string{"client_id": {c.ID}}
				ctx.StaticClients = append(ctx.StaticClients, c)
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "secret post authn",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {c.Secret},
				}
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "secret post authn invalid secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {"invalid_secret"},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "secret post authn missing secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {c.ID},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "secret post authn invalid id",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				ctx.Request.SetBasicAuth(c.ID, c.Secret)
				ctx.Request.PostForm = map[string][]string{
					"client_secret": {"invalid_secret"},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "secret post authn expired secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				expiredAt := timeutil.TimestampNow() - 1
				c.SecretExpiresAt = expiredAt
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {c.Secret},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "secret post authn zero secret expiry",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				zero := 0
				c.SecretExpiresAt = zero
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {c.Secret},
				}
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "basic secret authn",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				ctx.Request.SetBasicAuth(c.ID, c.Secret)
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "basic secret client may post its secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {c.Secret},
				}
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "post secret client may use basic auth",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretPost)
				ctx.Request.SetBasicAuth(c.ID, c.Secret)
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "posted secret rejected when secret post is disabled",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				ctx.AuthnMethods = []goidc.AuthnMethod{goidc.AuthnMethodSecretBasic}
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {c.Secret},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "basic secret authn invalid secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				ctx.Request.SetBasicAuth(c.ID, "invalid_secret")
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "basic secret authn missing secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {c.ID},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "basic secret authn expired secret",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				expiredAt := timeutil.TimestampNow() - 1
				c.SecretExpiresAt = expiredAt
				ctx.Request.SetBasicAuth(c.ID, c.Secret)
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "basic secret authn zero secret expiry",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c := setUpSecretAuthn(t, goidc.AuthnMethodSecretBasic)
				zero := 0
				c.SecretExpiresAt = zero
				ctx.Request.SetBasicAuth(c.ID, c.Secret)
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "private key jwt success",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
					goidc.ClaimTokenID:  "random_jti",
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "private key jwt client informed signing algorithm",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				c.TokenAuthnSigAlg = goidc.SignatureAlgorithm(jwk.Algorithm)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
					goidc.ClaimTokenID:  "random_jti",
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantClientID: "random_client_id",
		},
		{
			name: "private key jwt client informed signing algorithm invalid signature",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				c.TokenAuthnSigAlg = goidc.SigAlgPS256
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt invalid audience claim",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt invalid expiry claim",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt cannot identify jwk",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				c.JWKS = &goidc.JSONWebKeySet{}
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt invalid signing key",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
				}
				invalidJWK := oidctest.PrivateRS256JWK(t, jwk.KeyID, goidc.KeyUsageSignature)
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, invalidJWK)},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt invalid assertion",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, _ := setUpPrivateKeyJWTAuthn(t)
				ctx.Request.PostForm = map[string][]string{
					"client_id":             {c.ID},
					"client_assertion":      {"invalid_assertion"},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "private key jwt invalid assertion type",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx, c, jwk := setUpPrivateKeyJWTAuthn(t)
				now := timeutil.TimestampNow()
				claims := map[string]any{
					goidc.ClaimIssuer:   c.ID,
					goidc.ClaimSubject:  c.ID,
					goidc.ClaimAudience: ctx.Issuer(),
					goidc.ClaimIssuedAt: now,
					goidc.ClaimExpiry:   now + ctx.JWTLifetimeSecs - 10,
				}
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {oidctest.Sign(t, claims, jwk)},
					"client_assertion_type": {"invalid_assertion_type"},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "different client ids",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodNone,
					},
				}
				ctx := oidctest.NewContext(t)
				ctx.StaticClients = append(ctx.StaticClients, c)
				ctx.AuthnMethodPrivateKeyJWTSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgPS256}
				ctx.Request.PostForm = map[string][]string{
					"client_id":             {c.ID},
					"client_assertion":      {"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJpbnZhbGlkX2NsaWVudF9pZCIsInN1YiI6ImludmFsaWRfY2xpZW50X2lkIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.Nog3Y_jeWO0dugsTKCxLx_vGcCbE6kRHzo7wAvfnKe7_uCW9UB1f-WhX4fMKXvJ8v-bScuyx2pTgy4C6ie0ZAcOn_XESblpr_0epoUF2ibdR5DGPKcrPs-S8jp8yvBOxbUmq0jyU9V5H33052h5gBsEAcYXnM150S-ch_1ISL1EgDiZrOm9lYhisp7Jp_mqUZx3OXjfWruz4d6oLe5FeCg7NsB5PpT_N26VZ6Qxt9x6OKUvphRHN1niETkf3_1uTr8CltHesfFl4NnaXSP5f7QStg9JKIpjgJnl-LeQe2C4tM8yHCTENxgHX4oTzrfiEfdN3TwoHDFNszcXnnAUQCg"},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "secret post custom verifier success",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				const hashedAtRest = "stored-hash-value"
				const presentedPlaintext = "hunter2"

				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodSecretPost,
					},
					Secret: hashedAtRest,
				}
				ctx.StaticClients = append(ctx.StaticClients, c)

				var called bool
				ctx.VerifyClientSecretFunc = func(_ context.Context, stored, presented string) error {
					called = true
					if stored != hashedAtRest {
						t.Errorf("stored = %q, want %q", stored, hashedAtRest)
					}
					if presented != presentedPlaintext {
						t.Errorf("presented = %q, want %q", presented, presentedPlaintext)
					}
					return nil
				}

				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {presentedPlaintext},
				}

				return ctx, func(t *testing.T) {
					if !called {
						t.Fatal("the custom verifier was not called")
					}
				}
			},
			wantClientID: "random_client_id",
		},
		{
			name: "secret post custom verifier failure",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodSecretPost,
					},
					Secret: "stored",
				}
				ctx.StaticClients = append(ctx.StaticClients, c)

				verifierErr := errors.New("mismatch")
				ctx.VerifyClientSecretFunc = func(_ context.Context, _, _ string) error {
					return verifierErr
				}

				ctx.Request.PostForm = map[string][]string{
					"client_id":     {c.ID},
					"client_secret": {"presented"},
				}

				return ctx, func(t *testing.T) {
					got, err := client.Authenticated(ctx, client.AuthnContextToken)
					if got != nil {
						t.Fatalf("client = %v, want nil", got)
					}
					if !errors.Is(err, verifierErr) {
						t.Fatalf("error = %v, want wrapped %v", err, verifierErr)
					}
				}
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "basic secret custom verifier success",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodSecretBasic,
					},
					Secret: "stored",
				}
				ctx.StaticClients = append(ctx.StaticClients, c)

				var called bool
				ctx.VerifyClientSecretFunc = func(_ context.Context, _, _ string) error {
					called = true
					return nil
				}

				ctx.Request.SetBasicAuth(c.ID, "presented")

				return ctx, func(t *testing.T) {
					if !called {
						t.Fatal("the custom verifier was not called for client_secret_basic")
					}
				}
			},
			wantClientID: "random_client_id",
		},
		{
			name: "unsupported authn method",
			setup: func(t *testing.T) (oidc.Context, func(*testing.T)) {
				ctx := oidctest.NewContext(t)
				ctx.AuthnMethods = []goidc.AuthnMethod{goidc.AuthnMethodSecretPost}
				c := &goidc.Client{
					ID: "random_client_id",
					ClientMeta: goidc.ClientMeta{
						TokenAuthnMethod: goidc.AuthnMethodPrivateKeyJWT,
					},
				}
				ctx.StaticClients = append(ctx.StaticClients, c)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {c.ID},
				}
				return ctx, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, validate := test.setup(t)

			authnCtx := test.authnCtx
			if authnCtx == "" {
				authnCtx = client.AuthnContextToken
			}
			got, err := client.Authenticated(ctx, authnCtx)

			if test.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error %q", test.wantErr)
				}
				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("invalid error type: %T", err)
				}
				if oidcErr.Code != test.wantErr {
					t.Fatalf("error code = %s, want %s", oidcErr.Code, test.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got == nil {
					t.Fatal("expected authenticated client")
				}
				if got.ID != test.wantClientID {
					t.Fatalf("client ID = %q, want %q", got.ID, test.wantClientID)
				}
			}

			if validate != nil {
				validate(t)
			}
		})
	}
}

func TestExtractID(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(*testing.T) oidc.Context
		wantID  string
		wantErr bool
	}{
		{
			name: "from post form",
			setup: func(t *testing.T) oidc.Context {
				ctx := oidctest.NewContext(t)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {"my_client"},
				}
				return ctx
			},
			wantID: "my_client",
		},
		{
			name: "from basic auth",
			setup: func(t *testing.T) oidc.Context {
				ctx := oidctest.NewContext(t)
				ctx.Request.SetBasicAuth("my_client", "secret")
				return ctx
			},
			wantID: "my_client",
		},
		{
			name: "from assertion",
			setup: func(t *testing.T) oidc.Context {
				ctx := oidctest.NewContext(t)
				ctx.AuthnMethodPrivateKeyJWTSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgRS256}
				jwk := oidctest.PrivateRS256JWK(t, "key1", goidc.KeyUsageSignature)
				assertion := oidctest.Sign(t, map[string]any{
					goidc.ClaimIssuer:  "my_client",
					goidc.ClaimSubject: "my_client",
				}, jwk)
				ctx.Request.PostForm = map[string][]string{
					"client_assertion":      {assertion},
					"client_assertion_type": {string(goidc.AssertionTypeJWTBearer)},
				}
				return ctx
			},
			wantID: "my_client",
		},
		{
			name: "conflicting ids",
			setup: func(t *testing.T) oidc.Context {
				ctx := oidctest.NewContext(t)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {"client_a"},
				}
				ctx.Request.SetBasicAuth("client_b", "secret")
				return ctx
			},
			wantErr: true,
		},
		{
			name: "no client id",
			setup: func(t *testing.T) oidc.Context {
				ctx := oidctest.NewContext(t)
				return ctx
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := test.setup(t)
			id, err := client.ExtractID(ctx)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if id != test.wantID {
				t.Fatalf("id = %q, want %q", id, test.wantID)
			}
		})
	}
}

func setUpSecretAuthn(t *testing.T, secretAuthnMethod goidc.AuthnMethod) (oidc.Context, *goidc.Client) {
	t.Helper()

	ctx := oidctest.NewContext(t)
	c := &goidc.Client{
		ID: "random_client_id",
		ClientMeta: goidc.ClientMeta{
			TokenAuthnMethod: secretAuthnMethod,
		},
		Secret: "password",
	}
	ctx.StaticClients = append(ctx.StaticClients, c)

	return ctx, c
}

func setUpPrivateKeyJWTAuthn(t *testing.T) (ctx oidc.Context, c *goidc.Client, jwk goidc.JSONWebKey) {
	t.Helper()

	ctx = oidctest.NewContext(t)
	ctx.AuthnMethodPrivateKeyJWTSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgRS256, goidc.SigAlgPS256}
	ctx.JWTLifetimeSecs = 60

	jwk = oidctest.PrivateRS256JWK(t, "rsa256_key", goidc.KeyUsageSignature)
	c = &goidc.Client{
		ID: "random_client_id",
		ClientMeta: goidc.ClientMeta{
			TokenAuthnMethod: goidc.AuthnMethodPrivateKeyJWT,
			JWKS: &goidc.JSONWebKeySet{
				Keys: []goidc.JSONWebKey{jwk.Public()},
			},
		},
	}
	ctx.StaticClients = append(ctx.StaticClients, c)

	return ctx, c, jwk
}
