package userinfo

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/strutil"
	"github.com/zibyn/polaris/internal/oidc/internal/token"
)

func handleUserInfoRequest(ctx oidc.Context) (response, error) {
	accessToken, _, ok := ctx.AuthorizationToken()
	if !ok {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidToken, "invalid token", errors.New("authorization bearer token is required"))
	}

	tokenInfo, err := token.ValidateAccessToken(ctx, accessToken)
	if errors.Is(err, goidc.ErrNotFound) {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidToken, "invalid token", errors.New("the access token is inactive or expired"))
	}
	if err != nil {
		return response{}, fmt.Errorf("could not validate the access token: %w", err)
	}

	if !strutil.ContainsOpenID(tokenInfo.Scopes) {
		return response{}, goidc.WrapError(goidc.ErrorCodeAccessDenied, "access denied", errors.New("the access token does not include the openid scope"))
	}

	grant := tokenInfo.Grant
	c, err := client.Client(ctx, grant.ClientID)
	if err != nil {
		return response{}, fmt.Errorf("could not load the client for the active token: %w", err)
	}

	subType := ctx.SubIdentifierTypeDefault
	if c.SubIdentifierType != "" && slices.Contains(ctx.SubIdentifierTypes, c.SubIdentifierType) {
		subType = c.SubIdentifierType
	}

	sub := grant.Subject
	if subType == goidc.SubIdentifierPairwise {
		sub = ctx.PairwiseSubject(grant.Subject, c)
	}

	claims := map[string]any{
		goidc.ClaimSubject: sub,
	}
	maps.Copy(claims, ctx.UserInfoClaims(grant))

	// If the client doesn't require the user info to be signed, just return the claims as a JSON object.
	if c.UserInfoSigAlg == "" {
		return response{claims: claims}, nil
	}

	claims[goidc.ClaimIssuer] = ctx.Issuer()
	claims[goidc.ClaimAudience] = c.ID

	alg := ctx.UserInfoDefaultSigAlg
	if c.UserInfoSigAlg != "" && slices.Contains(ctx.UserInfoSigAlgs, c.UserInfoSigAlg) {
		alg = c.UserInfoSigAlg
	}

	claimsJWS, err := ctx.Sign(claims, alg, nil)
	if err != nil {
		return response{}, fmt.Errorf("could not sign the user info claims: %w", err)
	}

	return response{
		jwtClaims: claimsJWS,
	}, nil
}
