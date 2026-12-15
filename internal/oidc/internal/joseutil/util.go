package joseutil

import (
	"encoding/base64"
	"encoding/json"
	"regexp"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zibyn/polaris/internal/oidc/goidc"
)

func Sign(claims any, signer jose.SigningKey, opts *jose.SignerOptions) (string, error) {
	if opts == nil {
		opts = &jose.SignerOptions{}
	}
	if _, ok := opts.ExtraHeaders[jose.HeaderType]; !ok {
		opts = opts.WithType("JWT")
	}

	joseSigner, err := jose.NewSigner(signer, opts)
	if err != nil {
		return "", err
	}

	jws, err := jwt.Signed(joseSigner).Claims(claims).Serialize()
	if err != nil {
		return "", err
	}

	return jws, nil
}

func Unsigned(claims any, opts *jose.SignerOptions) string {
	if opts == nil {
		opts = &jose.SignerOptions{}
	}
	if _, ok := opts.ExtraHeaders[jose.HeaderType]; !ok {
		opts = opts.WithType("JWT")
	}

	header := map[string]any{
		"alg": goidc.SigAlgNone,
		"typ": opts.ExtraHeaders[jose.HeaderType],
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		panic(err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	return headerB64 + "." + claimsB64 + "."
}

func IsJWS(token string) bool {
	isJWS, _ := regexp.MatchString("(^[\\w-]+\\.[\\w-]+\\.[\\w-]+$)", token)
	return isJWS
}

func KeyUsage(key goidc.JSONWebKey) goidc.KeyUsage {
	if key.Use != "" {
		return goidc.KeyUsage(key.Use)
	}

	switch key.Algorithm {
	case string(goidc.SigAlgRS256), string(goidc.SigAlgRS384), string(goidc.SigAlgRS512),
		string(goidc.SigAlgES256), string(goidc.SigAlgES384), string(goidc.SigAlgES512),
		string(goidc.SigAlgPS256), string(goidc.SigAlgPS384), string(goidc.SigAlgPS512),
		string(goidc.SigAlgHS256), string(goidc.SigAlgHS384), string(goidc.SigAlgHS512):
		return goidc.KeyUsageSignature
	default:
		return ""
	}
}
