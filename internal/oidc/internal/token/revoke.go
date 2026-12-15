package token

import (
	"errors"
	"fmt"
	"slices"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/joseutil"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

func Revoke(ctx oidc.Context, tkn string, c *goidc.Client) error {
	if joseutil.IsJWS(tkn) {
		// Access tokens are JWTs and are not stored; revocation of an access
		// token therefore has no effect and the endpoint succeeds.
		return nil
	}
	if !slices.Contains(ctx.GrantTypes, goidc.GrantRefreshToken) {
		return nil
	}

	grant, err := ctx.RefreshGrantByRefreshToken(tkn)
	if err != nil {
		if errors.Is(err, goidc.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("could not fetch grant by refresh token: %w", err)
	}

	if grant.RefreshTokenExpiresAt != 0 && timeutil.TimestampNow() >= grant.RefreshTokenExpiresAt {
		return nil
	}
	if grant.RevokedAt != 0 {
		return nil
	}
	if c != nil && c.ID != grant.ClientID {
		return goidc.WrapError(goidc.ErrorCodeAccessDenied, "access denied", errors.New("the token belongs to a different client"))
	}

	grant.RevokedAt = timeutil.TimestampNow()
	if err := ctx.SaveGrant(grant); err != nil {
		return fmt.Errorf("could not save grant: %w", err)
	}
	return nil
}

func revoke(ctx oidc.Context, req queryRequest) error {
	if req.token == "" {
		return goidc.WrapError(goidc.ErrorCodeInvalidRequest, "invalid request", errors.New("token is required"))
	}

	c, err := client.Authenticated(ctx, client.AuthnContextTokenRevocation)
	if err != nil {
		return err
	}

	if !ctx.TokenRevocationIsClientAllowed(c) {
		return goidc.WrapError(goidc.ErrorCodeAccessDenied, "access denied", errors.New("the client is not allowed to use the revocation endpoint"))
	}

	return Revoke(ctx, req.token, c)
}
