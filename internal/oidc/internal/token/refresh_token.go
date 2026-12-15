package token

import (
	"errors"
	"fmt"
	"slices"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/strutil"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

func generateRefreshToken(ctx oidc.Context, req request) (response, error) {
	if req.refreshToken == "" {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidRequest, "invalid request",
			fmt.Errorf("refresh_token is required"))
	}

	c, err := client.Authenticated(ctx, client.AuthnContextToken)
	if err != nil {
		return response{}, err
	}

	grant, err := ctx.RefreshGrantByRefreshToken(req.refreshToken)
	if err != nil {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", fmt.Errorf("could not load the grant by refresh token: %w", err))
	}

	if !slices.Contains(c.GrantTypes, goidc.GrantRefreshToken) {
		return response{}, goidc.WrapError(goidc.ErrorCodeUnauthorizedClient, "unauthorized client", fmt.Errorf("the client is not allowed to use the %s grant type", goidc.GrantRefreshToken))
	}

	if c.ID != grant.ClientID {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", fmt.Errorf("the refresh token belongs to client %q, not %q", grant.ClientID, c.ID))
	}

	if grant.RevokedAt != 0 {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", errors.New("the grant associated to the refresh token was revoked"))
	}

	if grant.RefreshTokenExpiresAt != 0 && timeutil.TimestampNow() >= grant.RefreshTokenExpiresAt {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", fmt.Errorf("the refresh token expired at %d", grant.RefreshTokenExpiresAt))
	}

	if err := validateScopes(ctx, req, c, &scopeValidationOptions{granted: grant.Scopes}); err != nil {
		return response{}, err
	}

	var refreshToken string
	if ctx.RefreshTokenRotationEnabled {
		refreshToken = ctx.RefreshToken()
		grant.PreviousRefreshToken = grant.RefreshToken
		grant.RefreshToken = refreshToken
		if ctx.RefreshTokenLifetimeSecs != 0 {
			grant.RefreshTokenExpiresAt = timeutil.TimestampNow() + ctx.RefreshTokenLifetimeSecs
		} else {
			grant.RefreshTokenExpiresAt = 0
		}
	}
	if err := ctx.HandleGrant(goidc.GrantRefreshToken, grant); err != nil {
		return response{}, fmt.Errorf("could not handle grant: %w", err)
	}
	if err := ctx.SaveGrant(grant); err != nil {
		return response{}, err
	}

	tkn, tokenValue, err := Issue(ctx, grant, c, &IssuanceOptions{Scopes: req.scopes})
	if err != nil {
		return response{}, err
	}

	tokenResp := response{
		AccessToken:  tokenValue,
		ExpiresIn:    tkn.LifetimeSecs(),
		TokenType:    tkn.Type,
		Scopes:       tkn.Scopes,
		RefreshToken: refreshToken,
	}

	if strutil.ContainsOpenID(tkn.Scopes) {
		tokenResp.IDToken, err = MakeIDToken(ctx, c, IDTokenOptions{
			Subject: grant.Subject,
			Nonce:   grant.AuthParams.Nonce,
			Claims:  ctx.IDTokenClaims(grant),
		})
		if err != nil {
			return response{}, fmt.Errorf("could not generate id token during refresh token grant: %w", err)
		}
	}

	return tokenResp, nil
}
