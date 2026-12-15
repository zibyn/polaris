package token

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/joseutil"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidctest"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

func TestMakeIDToken(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(*testing.T) (oidc.Context, *goidc.Client, IDTokenOptions)
		validate func(*testing.T, oidc.Context, *goidc.Client, IDTokenOptions, string)
	}{
		{
			name: "signed",
			setup: func(t *testing.T) (oidc.Context, *goidc.Client, IDTokenOptions) {
				ctx := oidctest.NewContext(t)
				client, _ := oidctest.NewClient(t)
				return ctx, client, IDTokenOptions{
					Subject: "random_subject",
					Claims:  map[string]any{"random_claim": "random_value"},
				}
			},
			validate: func(t *testing.T, ctx oidc.Context, client *goidc.Client, opts IDTokenOptions, idToken string) {
				claims, err := oidctest.SafeClaims(idToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}

				now := timeutil.TimestampNow()
				want := map[string]any{
					"iss":          ctx.Issuer(),
					"sub":          opts.Subject,
					"aud":          client.ID,
					"random_claim": "random_value",
					"iat":          float64(now),
					"exp":          float64(now + ctx.IDTokenLifetimeSecs),
				}
				if diff := cmp.Diff(claims, want, cmpopts.EquateApprox(0, 1)); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "unsigned",
			setup: func(t *testing.T) (oidc.Context, *goidc.Client, IDTokenOptions) {
				ctx := oidctest.NewContext(t)
				ctx.IDTokenSigAlgs = append(ctx.IDTokenSigAlgs, goidc.SigAlgNone)
				client, _ := oidctest.NewClient(t)
				client.IDTokenSigAlg = goidc.SigAlgNone
				return ctx, client, IDTokenOptions{
					Subject: "random_subject",
					Claims:  map[string]any{"random_claim": "random_value"},
				}
			},
			validate: func(t *testing.T, ctx oidc.Context, client *goidc.Client, opts IDTokenOptions, idToken string) {
				claims, err := oidctest.UnsafeClaims(idToken, goidc.SigAlgNone)
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}

				now := timeutil.TimestampNow()
				want := map[string]any{
					"iss":          ctx.Issuer(),
					"sub":          opts.Subject,
					"aud":          client.ID,
					"random_claim": "random_value",
					"iat":          float64(now),
					"exp":          float64(now + ctx.IDTokenLifetimeSecs),
				}
				if diff := cmp.Diff(claims, want, cmpopts.EquateApprox(0, 1)); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "pairwise subject",
			setup: func(t *testing.T) (oidc.Context, *goidc.Client, IDTokenOptions) {
				ctx := oidctest.NewContext(t)
				ctx.SubIdentifierTypes = []goidc.SubIdentifierType{goidc.SubIdentifierPairwise}
				ctx.PairwiseSubjectFunc = func(_ context.Context, sub string, client *goidc.Client) string {
					parsedURL, _ := url.Parse(client.SectorIdentifierURI)
					return parsedURL.Hostname() + "_" + sub
				}

				client, _ := oidctest.NewClient(t)
				client.SubIdentifierType = goidc.SubIdentifierPairwise
				client.SectorIdentifierURI = "https://example.com/redirect_uris.json"

				return ctx, client, IDTokenOptions{Subject: "random_subject"}
			},
			validate: func(t *testing.T, ctx oidc.Context, client *goidc.Client, _ IDTokenOptions, idToken string) {
				claims, err := oidctest.SafeClaims(idToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}

				now := timeutil.TimestampNow()
				want := map[string]any{
					"iss": ctx.Issuer(),
					"sub": "example.com_random_subject",
					"aud": client.ID,
					"iat": float64(now),
					"exp": float64(now + ctx.IDTokenLifetimeSecs),
				}
				if diff := cmp.Diff(claims, want, cmpopts.EquateApprox(0, 1)); diff != "" {
					t.Error(diff)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, client, opts := test.setup(t)

			idToken, err := MakeIDToken(ctx, client, opts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			test.validate(t, ctx, client, opts, idToken)
		})
	}
}

func TestIssue(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(*testing.T) (oidc.Context, *goidc.Grant, *goidc.Client)
		validate func(*testing.T, oidc.Context, *goidc.Token, *goidc.Grant, *goidc.Client, string)
	}{
		{
			name: "jwt",
			setup: func(t *testing.T) (oidc.Context, *goidc.Grant, *goidc.Client) {
				ctx := oidctest.NewContext(t)
				ctx.TokenClaimsFunc = func(_ context.Context, _ *goidc.Token, _ *goidc.Grant) map[string]any {
					return map[string]any{"random_claim": "random_value"}
				}
				client, _ := oidctest.NewClient(t)
				grant := &goidc.Grant{
					ID:       "grant_id",
					Subject:  "random_subject",
					ClientID: client.ID,
				}
				return ctx, grant, client
			},
			validate: func(t *testing.T, ctx oidc.Context, tkn *goidc.Token, grant *goidc.Grant, client *goidc.Client, tokenValue string) {

				claims, err := oidctest.SafeClaims(tokenValue, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}

				now := timeutil.TimestampNow()
				want := map[string]any{
					"iss":          ctx.Issuer(),
					"sub":          grant.Subject,
					"client_id":    client.ID,
					"scope":        grant.Scopes,
					"grant_id":     grant.ID,
					"exp":          float64(tkn.ExpiresAt),
					"iat":          float64(now),
					"random_claim": "random_value",
				}
				if diff := cmp.Diff(
					claims,
					want,
					cmpopts.IgnoreMapEntries(func(k string, _ any) bool { return k == "jti" }),
					cmpopts.EquateApprox(0, 1),
				); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "jwt with pairwise subject",
			setup: func(t *testing.T) (oidc.Context, *goidc.Grant, *goidc.Client) {
				ctx := oidctest.NewContext(t)
				ctx.SubIdentifierTypes = []goidc.SubIdentifierType{goidc.SubIdentifierPairwise}
				ctx.PairwiseSubjectFunc = func(_ context.Context, sub string, client *goidc.Client) string {
					parsedURL, _ := url.Parse(client.SectorIdentifierURI)
					return parsedURL.Hostname() + "_" + sub
				}

				client, _ := oidctest.NewClient(t)
				client.SubIdentifierType = goidc.SubIdentifierPairwise
				client.SectorIdentifierURI = "https://example.com/redirect_uris.json"

				grant := &goidc.Grant{
					ID:       "grant_id",
					Subject:  "random_subject",
					ClientID: client.ID,
				}
				return ctx, grant, client
			},
			validate: func(t *testing.T, ctx oidc.Context, tkn *goidc.Token, grant *goidc.Grant, client *goidc.Client, tokenValue string) {
				if tkn.Subject != grant.Subject {
					t.Fatalf("Token.Subject = %s, want %s", tkn.Subject, grant.Subject)
				}

				claims, err := oidctest.SafeClaims(tokenValue, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}

				wantSub := "example.com_random_subject"
				if claims[goidc.ClaimSubject] != wantSub {
					t.Fatalf("JWT sub = %v, want %s", claims[goidc.ClaimSubject], wantSub)
				}
			},
		},
		{
			name: "unsigned jwt",
			setup: func(t *testing.T) (oidc.Context, *goidc.Grant, *goidc.Client) {
				ctx := oidctest.NewContext(t)
				ctx.TokenOptionsFunc = func(_ context.Context, _ *goidc.Grant, _ *goidc.Client) goidc.TokenOptions {
					return goidc.NewJWTTokenOptions(goidc.SigAlgNone, 60)
				}
				ctx.TokenClaimsFunc = func(_ context.Context, _ *goidc.Token, _ *goidc.Grant) map[string]any {
					return map[string]any{"random_claim": "random_value"}
				}
				client, _ := oidctest.NewClient(t)
				grant := &goidc.Grant{
					ID:       "grant_id",
					Subject:  "random_subject",
					ClientID: client.ID,
				}
				return ctx, grant, client
			},
			validate: func(t *testing.T, _ oidc.Context, tkn *goidc.Token, _ *goidc.Grant, _ *goidc.Client, tokenValue string) {
				if !!joseutil.IsJWS(tokenValue) {
					t.Fatalf("got %s, want unsigned", tokenValue)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, grant, client := test.setup(t)

			tkn, tokenValue, err := Issue(ctx, grant, client, nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			test.validate(t, ctx, tkn, grant, client, tokenValue)
		})
	}
}

func TestGenerateToken(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(*testing.T) (oidc.Context, request, *goidc.Client)
		wantErr  goidc.ErrorCode
		validate func(*testing.T, oidc.Context, response, *goidc.Client)
	}{
		{
			name: "unsupported grant type",
			setup: func(t *testing.T) (oidc.Context, request, *goidc.Client) {
				ctx := oidctest.NewContext(t)
				client, secret := oidctest.NewClient(t)
				ctx.StaticClients = append(ctx.StaticClients, client)
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {client.ID},
					"client_secret": {secret},
				}
				return ctx, request{grantType: "urn:unsupported"}, client
			},
			wantErr: goidc.ErrorCodeUnsupportedGrantType,
		},
		{
			name: "client not found",
			setup: func(t *testing.T) (oidc.Context, request, *goidc.Client) {
				ctx := oidctest.NewContext(t)
				ctx.Request.PostForm = map[string][]string{
					"client_id": {"invalid_client_id"},
				}
				return ctx, request{
					grantType: goidc.GrantClientCredentials,
					scopes:    "scope1",
				}, nil
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
		{
			name: "unauthenticated client",
			setup: func(t *testing.T) (oidc.Context, request, *goidc.Client) {
				client, _ := oidctest.NewClient(t)
				ctx := oidctest.NewContext(t)
				ctx.StaticClients = append(ctx.StaticClients, client)
				ctx.Request.PostForm = map[string][]string{
					"client_id":     {client.ID},
					"client_secret": {"invalid_secret"},
				}
				return ctx, request{
					grantType: goidc.GrantClientCredentials,
					scopes:    client.ScopeIDs,
				}, client
			},
			wantErr: goidc.ErrorCodeInvalidClient,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, req, client := test.setup(t)

			resp, err := generateToken(ctx, req)

			if test.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error %q", test.wantErr)
				}

				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("expected goidc.Error, got %v", err)
				}
				if oidcErr.Code != test.wantErr {
					t.Fatalf("Code = %s, want %s", oidcErr.Code, test.wantErr)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if test.validate != nil {
				test.validate(t, ctx, resp, client)
			}
		})
	}
}
