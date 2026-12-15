package token

import (
	"errors"
	"testing"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/hashutil"
	"github.com/zibyn/polaris/internal/oidc/internal/oidctest"
)

func TestValidatePKCE(t *testing.T) {
	plainVerifier := "0123456789abcdef0123456789abcdef0123456789a"
	shaVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	tests := []struct {
		name    string
		setup   func(*testing.T) (request, *goidc.Grant)
		wantErr goidc.ErrorCode
	}{
		{
			name: "disabled",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: "anything"}, &goidc.Grant{}
			},
		},
		{
			name: "missing previous challenge with verifier",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: shaVerifier}, &goidc.Grant{}
			},
			wantErr: goidc.ErrorCodeInvalidGrant,
		},
		{
			name: "plain valid",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: plainVerifier}, &goidc.Grant{
					AuthParams: goidc.AuthorizationParameters{
						CodeChallenge:       plainVerifier,
						CodeChallengeMethod: goidc.CodeChallengeMethodPlain,
					},
				}
			},
		},
		{
			name: "plain invalid",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: "0123456789abcdef0123456789abcdef0123456789b"}, &goidc.Grant{
					AuthParams: goidc.AuthorizationParameters{
						CodeChallenge:       plainVerifier,
						CodeChallengeMethod: goidc.CodeChallengeMethodPlain,
					},
				}
			},
			wantErr: goidc.ErrorCodeInvalidGrant,
		},
		{
			name: "sha256 valid",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: shaVerifier}, &goidc.Grant{
					AuthParams: goidc.AuthorizationParameters{
						CodeChallenge:       hashutil.Thumbprint(shaVerifier),
						CodeChallengeMethod: goidc.CodeChallengeMethodSHA256,
					},
				}
			},
		},
		{
			name: "sha256 invalid",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: "wrong_verifier_value_here_0000000000000000000"}, &goidc.Grant{
					AuthParams: goidc.AuthorizationParameters{
						CodeChallenge:       hashutil.Thumbprint(shaVerifier),
						CodeChallengeMethod: goidc.CodeChallengeMethodSHA256,
					},
				}
			},
			wantErr: goidc.ErrorCodeInvalidGrant,
		},
		{
			name: "too short",
			setup: func(*testing.T) (request, *goidc.Grant) {
				return request{codeVerifier: "short"}, &goidc.Grant{
					AuthParams: goidc.AuthorizationParameters{
						CodeChallenge:       "some_challenge",
						CodeChallengeMethod: goidc.CodeChallengeMethodSHA256,
					},
				}
			},
			wantErr: goidc.ErrorCodeInvalidGrant,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := oidctest.NewContext(t)
			ctx.PKCEEnabled = test.name != "disabled"
			ctx.PKCEDefaultChallengeMethod = goidc.CodeChallengeMethodSHA256
			ctx.PKCEChallengeMethods = []goidc.CodeChallengeMethod{
				goidc.CodeChallengeMethodPlain,
				goidc.CodeChallengeMethodSHA256,
			}

			req, grant := test.setup(t)
			err := validatePKCE(ctx, req, grant)

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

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
		})
	}
}

func TestValidateScopes(t *testing.T) {
	tests := []struct {
		name    string
		req     request
		opts    *scopeValidationOptions
		wantErr goidc.ErrorCode
	}{
		{
			name: "empty request scopes",
			req:  request{},
		},
		{
			name:    "invalid requested scope",
			req:     request{scopes: "openid scope_not_granted"},
			opts:    &scopeValidationOptions{granted: "openid scope1"},
			wantErr: goidc.ErrorCodeInvalidScope,
		},
		{
			name:    "empty grant rejects requested scope",
			req:     request{scopes: "openid"},
			opts:    &scopeValidationOptions{},
			wantErr: goidc.ErrorCodeInvalidScope,
		},
		{
			name: "nil options allow client scope",
			req:  request{scopes: "openid"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := oidctest.NewContext(t)
			client, _ := oidctest.NewClient(t)

			err := validateScopes(ctx, test.req, client, test.opts)

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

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
		})
	}
}
