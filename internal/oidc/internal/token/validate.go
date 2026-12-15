package token

import (
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
)

// AccessTokenInfo is the validated content of an access token.
type AccessTokenInfo struct {
	Grant  *goidc.Grant
	Scopes string
}

// ValidateAccessToken parses and validates a JWT access token issued by this
// provider. It returns goidc.ErrNotFound when the token is invalid, expired or
// its grant was revoked.
func ValidateAccessToken(ctx oidc.Context, rawToken string) (AccessTokenInfo, error) {
	algs, err := ctx.SigAlgs()
	if err != nil {
		return AccessTokenInfo{}, fmt.Errorf("could not fetch signature algorithms: %w", err)
	}

	parsedToken, err := jwt.ParseSigned(rawToken, algs)
	if err != nil {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	if len(parsedToken.Headers) != 1 || parsedToken.Headers[0].KeyID == "" {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	keyID := parsedToken.Headers[0].KeyID
	publicKey, err := ctx.PublicJWK(keyID)
	if err != nil || publicKey.Use != string(goidc.KeyUsageSignature) {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	var claims struct {
		jwt.Claims
		GrantID  string `json:"grant_id"`
		ClientID string `json:"client_id"`
		Scopes   string `json:"scope"`
	}
	if err := parsedToken.Claims(publicKey.Key, &claims); err != nil {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: ctx.Issuer(),
	}, time.Duration(ctx.JWTLeewayTimeSecs)*time.Second); err != nil {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	grant, err := ctx.Grant(claims.GrantID)
	if err != nil {
		if errors.Is(err, goidc.ErrNotFound) {
			return AccessTokenInfo{}, goidc.ErrNotFound
		}
		return AccessTokenInfo{}, fmt.Errorf("could not fetch the grant for access token validation: %w", err)
	}

	if grant.RevokedAt != 0 {
		return AccessTokenInfo{}, goidc.ErrNotFound
	}

	return AccessTokenInfo{Grant: grant, Scopes: claims.Scopes}, nil
}

// IDToken parses and validates an ID token issued by this provider.
func IDToken(ctx oidc.Context, rawToken string) (goidc.IDToken, error) {
	return parseIDToken(ctx, rawToken, false)
}

// IDTokenHint is IDToken for a logout id_token_hint, which may have
// expired: RP-Initiated Logout 1.0 §2 says the OP SHOULD accept it anyway.
func IDTokenHint(ctx oidc.Context, rawToken string) (goidc.IDToken, error) {
	return parseIDToken(ctx, rawToken, true)
}

func parseIDToken(ctx oidc.Context, rawToken string, expiredOK bool) (goidc.IDToken, error) {
	parsedToken, err := jwt.ParseSigned(rawToken, ctx.IDTokenSigAlgs)
	if err != nil {
		return goidc.IDToken{}, fmt.Errorf("could not parse id token: %w", err)
	}

	if len(parsedToken.Headers) != 1 || parsedToken.Headers[0].KeyID == "" {
		return goidc.IDToken{}, fmt.Errorf("id token must contain exactly one JOSE header with a key ID")
	}

	publicKey, err := ctx.PublicJWK(parsedToken.Headers[0].KeyID)
	if err != nil {
		return goidc.IDToken{}, fmt.Errorf("could not fetch signing key for id token: %w", err)
	}

	var claims jwt.Claims
	var idToken goidc.IDToken
	if err := parsedToken.Claims(publicKey.Key, &claims, &idToken); err != nil {
		return goidc.IDToken{}, fmt.Errorf("could not verify id token claims: %w", err)
	}

	if expiredOK {
		claims.Expiry = nil
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: ctx.Issuer(),
	}, time.Duration(ctx.JWTLeewayTimeSecs)*time.Second); err != nil {
		return goidc.IDToken{}, fmt.Errorf("id token validation failed: %w", err)
	}

	return idToken, nil
}
