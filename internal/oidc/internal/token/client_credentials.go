package token

import (
	"errors"
	"slices"
	"strings"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
)

func generateClientCredentialsToken(ctx oidc.Context, req request) (response, error) {
	c, err := client.Authenticated(ctx, client.AuthnContextToken)
	if err != nil {
		return response{}, err
	}

	if !slices.Contains(c.GrantTypes, goidc.GrantClientCredentials) {
		return response{}, goidc.WrapError(goidc.ErrorCodeUnauthorizedClient, "unauthorized client",
			errors.New("the client is not allowed to use the client_credentials grant type"))
	}

	if err := validateScopes(ctx, req, c, nil); err != nil {
		return response{}, err
	}

	scopes := []string{}
	for s := range strings.SplitSeq(req.scopes, " ") {
		if s != goidc.ScopeOpenID.ID {
			scopes = append(scopes, s)
		}
	}

	grant, err := NewGrant(ctx, c, GrantOptions{
		Type:     goidc.GrantClientCredentials,
		Subject:  c.ID,
		ClientID: c.ID,
		Scopes:   strings.Join(scopes, " "),
	})
	if err != nil {
		return response{}, err
	}

	tkn, tokenValue, err := Issue(ctx, grant, c, nil)
	if err != nil {
		return response{}, err
	}

	return response{
		AccessToken: tokenValue,
		ExpiresIn:   tkn.LifetimeSecs(),
		TokenType:   tkn.Type,
		Scopes:      tkn.Scopes,
	}, nil
}
