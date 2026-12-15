package token

import (
	"fmt"
	"maps"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
)

type IssuanceOptions struct {
	Scopes string
}

// Issue creates a new access token for the grant, persists both the grant and
// token, and returns the token and its serialized value.
func Issue(ctx oidc.Context, grant *goidc.Grant, c *goidc.Client, opts *IssuanceOptions) (*goidc.Token, string, error) {
	if opts == nil {
		opts = &IssuanceOptions{}
	}
	if c == nil {
		c = &goidc.Client{ID: grant.ClientID}
	}

	tknOpts := ctx.TokenOptions(grant, c)
	subType := ctx.SubIdentifierTypeDefault
	if c.SubIdentifierType != "" && slices.Contains(ctx.SubIdentifierTypes, c.SubIdentifierType) {
		subType = c.SubIdentifierType
	}

	now := timeutil.TimestampNow()
	tkn := &goidc.Token{
		GrantID:   grant.ID,
		Subject:   grant.Subject,
		ClientID:  grant.ClientID,
		Scopes:    grant.Scopes,
		CreatedAt: now,
		ExpiresAt: now + tknOpts.LifetimeSecs,
		Type:      goidc.TokenTypeBearer,
		SigAlg:    tknOpts.JWTSigAlg,
	}
	if opts.Scopes != "" {
		tkn.Scopes = opts.Scopes
	}

	tkn.ID = ctx.JWTID()

	sub := tkn.Subject
	if subType == goidc.SubIdentifierPairwise && grant.Subject != grant.ClientID {
		sub = ctx.PairwiseSubject(grant.Subject, c)
	}

	claims := map[string]any{
		goidc.ClaimTokenID:  tkn.ID,
		goidc.ClaimGrantID:  grant.ID,
		goidc.ClaimIssuer:   ctx.Issuer(),
		goidc.ClaimSubject:  sub,
		goidc.ClaimScope:    tkn.Scopes,
		goidc.ClaimIssuedAt: now,
		goidc.ClaimExpiry:   tkn.ExpiresAt,
	}

	if tkn.ClientID != "" {
		claims[goidc.ClaimClientID] = tkn.ClientID
	}

	maps.Copy(claims, ctx.TokenClaims(tkn, grant))

	signed, err := ctx.Sign(claims, tkn.SigAlg, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		return nil, "", fmt.Errorf("could not sign the access token: %w", err)
	}

	if err := ctx.HandleToken(tkn, grant); err != nil {
		return nil, "", err
	}

	return tkn, signed, nil
}

func MakeIDToken(ctx oidc.Context, c *goidc.Client, opts IDTokenOptions) (string, error) {
	alg := ctx.IDTokenDefaultSigAlg
	if c.IDTokenSigAlg != "" && slices.Contains(ctx.IDTokenSigAlgs, c.IDTokenSigAlg) {
		alg = c.IDTokenSigAlg
	}

	subType := ctx.SubIdentifierTypeDefault
	if c.SubIdentifierType != "" && slices.Contains(ctx.SubIdentifierTypes, c.SubIdentifierType) {
		subType = c.SubIdentifierType
	}

	sub := opts.Subject
	if subType == goidc.SubIdentifierPairwise {
		sub = ctx.PairwiseSubject(opts.Subject, c)
	}

	now := timeutil.TimestampNow()
	claims := map[string]any{
		goidc.ClaimSubject:  sub,
		goidc.ClaimIssuer:   ctx.Issuer(),
		goidc.ClaimIssuedAt: now,
		goidc.ClaimExpiry:   now + ctx.IDTokenLifetimeSecs,
	}

	// Avoid an empty client ID claim for anonymous clients.
	if c.ID != "" {
		claims[goidc.ClaimAudience] = c.ID
	}

	if opts.Nonce != "" {
		claims[goidc.ClaimNonce] = opts.Nonce
	}

	maps.Copy(claims, opts.Claims)

	idToken, err := ctx.Sign(claims, alg, nil)
	if err != nil {
		return "", fmt.Errorf("could not sign the id token: %w", err)
	}
	return idToken, nil
}

func generateToken(ctx oidc.Context, req request) (response, error) {
	if !slices.Contains(ctx.GrantTypes, req.grantType) {
		return response{}, goidc.NewError(goidc.ErrorCodeUnsupportedGrantType, "unsupported grant type")
	}

	switch req.grantType {
	case goidc.GrantClientCredentials:
		return generateClientCredentialsToken(ctx, req)
	case goidc.GrantAuthorizationCode:
		return generateAuthCodeToken(ctx, req)
	case goidc.GrantRefreshToken:
		return generateRefreshToken(ctx, req)
	default:
		return response{}, goidc.NewError(goidc.ErrorCodeUnsupportedGrantType, "unsupported grant type")
	}
}
