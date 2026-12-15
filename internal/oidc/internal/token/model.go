package token

import (
	"net/http"
	"slices"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

type GrantOptions struct {
	Type              goidc.GrantType
	Subject           string
	Username          string
	ClientID          string
	Scopes            string
	Nonce             string
	AuthCode          string
	AuthCodeExpiresAt int
	AuthParams        goidc.AuthorizationParameters
	Store             map[string]any
}

func NewGrant(ctx oidc.Context, c *goidc.Client, opts GrantOptions) (*goidc.Grant, error) {
	grant := &goidc.Grant{
		ID:                ctx.GrantID(),
		AuthCode:          opts.AuthCode,
		AuthCodeExpiresAt: opts.AuthCodeExpiresAt,
		Subject:           opts.Subject,
		Username:          opts.Username,
		ClientID:          opts.ClientID,
		Scopes:            opts.Scopes,
		Store:             opts.Store,
		AuthParams:        opts.AuthParams,
		CreatedAt:         timeutil.TimestampNow(),
	}
	if err := ctx.HandleGrant(opts.Type, grant); err != nil {
		return nil, err
	}

	if slices.Contains(ctx.GrantTypes, goidc.GrantRefreshToken) && slices.Contains(c.GrantTypes, goidc.GrantRefreshToken) &&
		opts.Subject != c.ID {
		grant.RefreshToken = ctx.RefreshToken()
		if ctx.RefreshTokenLifetimeSecs != 0 {
			grant.RefreshTokenExpiresAt = timeutil.TimestampNow() + ctx.RefreshTokenLifetimeSecs
		}
	}

	if err := ctx.SaveGrant(grant); err != nil {
		return nil, err
	}

	return grant, nil
}

type IDTokenOptions struct {
	Subject string
	Nonce   string
	Claims  map[string]any
}

type request struct {
	grantType    goidc.GrantType
	scopes       string
	code         string
	redirectURI  string
	refreshToken string
	codeVerifier string
}

func newRequest(r *http.Request) request {
	return request{
		grantType:    goidc.GrantType(r.PostFormValue("grant_type")),
		scopes:       r.PostFormValue("scope"),
		code:         r.PostFormValue("code"),
		redirectURI:  r.PostFormValue("redirect_uri"),
		refreshToken: r.PostFormValue("refresh_token"),
		codeVerifier: r.PostFormValue("code_verifier"),
	}
}

type response struct {
	AccessToken  string          `json:"access_token,omitempty"`
	IDToken      string          `json:"id_token,omitempty"`
	RefreshToken string          `json:"refresh_token,omitempty"`
	ExpiresIn    int             `json:"expires_in,omitempty"`
	TokenType    goidc.TokenType `json:"token_type,omitempty"`
	Scopes       string          `json:"scope,omitempty"`
}

type queryRequest struct {
	token string
}

func newQueryRequest(req *http.Request) queryRequest {
	return queryRequest{token: req.PostFormValue("token")}
}
