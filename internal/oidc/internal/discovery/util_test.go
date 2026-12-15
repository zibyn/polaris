package discovery

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidctest"
)

func TestOIDCConfig(t *testing.T) {
	tokenKey := oidctest.PrivateRS256JWK(t, "token_signature_key", goidc.KeyUsageSignature)
	userKey := oidctest.PrivateRS256JWK(t, "user_signature_key", goidc.KeyUsageSignature)
	config := &oidc.Configuration{
		Host:                  "https://example.com",
		JWKSEndpoint:          "/jwks",
		TokenEndpoint:         "/token",
		AuthorizationEndpoint: "/authorize",
		UserInfoEndpoint:      "/userinfo",
		Scopes:                []goidc.Scope{goidc.ScopeOpenID, goidc.ScopeEmail},
		JWKSFunc: func(ctx context.Context) (goidc.JSONWebKeySet, error) {
			return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{tokenKey, userKey}}, nil
		},
		ResponseTypes:          []goidc.ResponseType{goidc.ResponseTypeCode},
		ResponseModes:          []goidc.ResponseMode{goidc.ResponseModeQuery},
		Claims:                 []string{"random_claim"},
		ClaimTypes:             []goidc.ClaimType{goidc.ClaimTypeNormal},
		SubIdentifierTypes:     []goidc.SubIdentifierType{goidc.SubIdentifierPublic},
		IssuerRespParamEnabled: true,
		ClaimsParamEnabled:     true,
		ACRs:                   []goidc.ACR{"0"},
		DisplayValues:          []goidc.DisplayValue{goidc.DisplayValuePage},
		UserInfoDefaultSigAlg:  goidc.SignatureAlgorithm(userKey.Algorithm),
		UserInfoSigAlgs:        []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userKey.Algorithm)},
		IDTokenDefaultSigAlg:   goidc.SignatureAlgorithm(userKey.Algorithm),
		IDTokenSigAlgs:         []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userKey.Algorithm)},
		AuthnMethods: []goidc.AuthnMethod{
			goidc.AuthnMethodNone,
			goidc.AuthnMethodPrivateKeyJWT,
		},
		AuthnMethodPrivateKeyJWTSigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgPS256},
	}
	ctx := oidc.Context{Configuration: config}

	got := NewConfiguration(ctx)

	want := goidc.Configuration{
		Issuer:                     ctx.Issuer(),
		AuthorizationEndpoint:      ctx.Issuer() + ctx.AuthorizationEndpoint,
		TokenEndpoint:              ctx.Issuer() + ctx.TokenEndpoint,
		UserInfoEndpoint:           ctx.Issuer() + ctx.UserInfoEndpoint,
		JWKSEndpoint:               ctx.Issuer() + ctx.JWKSEndpoint,
		Scopes:                     []string{"openid", "email"},
		TokenAuthnMethods:          ctx.AuthnMethods,
		TokenAuthnSigAlgs:          []goidc.SignatureAlgorithm{goidc.SigAlgPS256},
		GrantTypes:                 ctx.GrantTypes,
		UserInfoSigAlgs:            []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userKey.Algorithm)},
		IDTokenSigAlgs:             []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userKey.Algorithm)},
		ResponseTypes:              ctx.ResponseTypes,
		ResponseModes:              ctx.ResponseModes,
		UserClaimsSupported:        ctx.Claims,
		ClaimTypesSupported:        ctx.ClaimTypes,
		SubIdentifierTypes:         ctx.SubIdentifierTypes,
		IssuerResponseParamEnabled: ctx.IssuerRespParamEnabled,
		ClaimsParamEnabled:         ctx.ClaimsParamEnabled,
		ACRs:                       []goidc.ACR{"0"},
		DisplayValues:              []goidc.DisplayValue{goidc.DisplayValuePage},
	}
	if diff := cmp.Diff(got, want); diff != "" {
		t.Error(diff)
	}
}

func TestOIDCConfig_WithVariants(t *testing.T) {
	tokenKey := oidctest.PrivateRS256JWK(t, "token_signature_key", goidc.KeyUsageSignature)
	userInfoKey := oidctest.PrivateRS256JWK(t, "user_info_signature_key", goidc.KeyUsageSignature)
	config := &oidc.Configuration{
		Host:                    "https://example.com",
		JWKSEndpoint:            "/jwks",
		TokenEndpoint:           "/token",
		AuthorizationEndpoint:   "/authorize",
		UserInfoEndpoint:        "/userinfo",
		TokenRevocationEndpoint: "/revoke",
		Scopes:                  []goidc.Scope{goidc.ScopeOpenID, goidc.ScopeEmail},
		JWKSFunc: func(ctx context.Context) (goidc.JSONWebKeySet, error) {
			return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{tokenKey, userInfoKey}}, nil
		},
		ResponseTypes:                   []goidc.ResponseType{goidc.ResponseTypeCode},
		ResponseModes:                   []goidc.ResponseMode{goidc.ResponseModeQuery},
		Claims:                          []string{"random_claim"},
		ClaimTypes:                      []goidc.ClaimType{goidc.ClaimTypeNormal},
		SubIdentifierTypes:              []goidc.SubIdentifierType{goidc.SubIdentifierPublic},
		IssuerRespParamEnabled:          true,
		ClaimsParamEnabled:              true,
		ACRs:                            []goidc.ACR{"0"},
		DisplayValues:                   []goidc.DisplayValue{goidc.DisplayValuePage},
		UserInfoDefaultSigAlg:           goidc.SignatureAlgorithm(userInfoKey.Algorithm),
		UserInfoSigAlgs:                 []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userInfoKey.Algorithm)},
		IDTokenDefaultSigAlg:            goidc.SignatureAlgorithm(userInfoKey.Algorithm),
		IDTokenSigAlgs:                  []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userInfoKey.Algorithm)},
		AuthnMethods:                    []goidc.AuthnMethod{goidc.AuthnMethodNone, goidc.AuthnMethodPrivateKeyJWT},
		AuthnMethodPrivateKeyJWTSigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgPS256},
		TokenRevocationEnabled:          true,
	}
	ctx := oidc.Context{Configuration: config}

	got := NewConfiguration(ctx)

	want := goidc.Configuration{
		Issuer:                      ctx.Issuer(),
		AuthorizationEndpoint:       ctx.Issuer() + ctx.AuthorizationEndpoint,
		TokenEndpoint:               ctx.Issuer() + ctx.TokenEndpoint,
		UserInfoEndpoint:            ctx.Issuer() + ctx.UserInfoEndpoint,
		JWKSEndpoint:                ctx.Issuer() + ctx.JWKSEndpoint,
		TokenRevocationEndpoint:     ctx.Issuer() + ctx.TokenRevocationEndpoint,
		Scopes:                      []string{"openid", "email"},
		TokenAuthnMethods:           ctx.AuthnMethods,
		TokenAuthnSigAlgs:           []goidc.SignatureAlgorithm{goidc.SigAlgPS256},
		TokenRevocationAuthnMethods: ctx.AuthnMethods,
		TokenRevocationAuthnSigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgPS256},
		GrantTypes:                  ctx.GrantTypes,
		UserInfoSigAlgs:             []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userInfoKey.Algorithm)},
		IDTokenSigAlgs:              []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(userInfoKey.Algorithm)},
		ResponseTypes:               ctx.ResponseTypes,
		ResponseModes:               ctx.ResponseModes,
		UserClaimsSupported:         ctx.Claims,
		ClaimTypesSupported:         ctx.ClaimTypes,
		SubIdentifierTypes:          ctx.SubIdentifierTypes,
		IssuerResponseParamEnabled:  ctx.IssuerRespParamEnabled,
		ClaimsParamEnabled:          ctx.ClaimsParamEnabled,
		ACRs:                        []goidc.ACR{"0"},
		DisplayValues:               []goidc.DisplayValue{goidc.DisplayValuePage},
	}
	if diff := cmp.Diff(got, want); diff != "" {
		t.Error(diff)
	}
}
