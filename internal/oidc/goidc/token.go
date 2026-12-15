package goidc

import (
	"context"
)

// Token represents an access token issued under a grant session.
// Each token has its own lifecycle and active fields snapshotted at issuance.
type Token struct {
	ID        string             `json:"id"`
	GrantID   string             `json:"grant_id"`
	ClientID  string             `json:"client_id"`
	Subject   string             `json:"sub"`
	CreatedAt int                `json:"created_at"`
	ExpiresAt int                `json:"expires_at"`
	RevokedAt int                `json:"revoked_at,omitempty"`
	Type      TokenType          `json:"type"`
	SigAlg    SignatureAlgorithm `json:"signature_algorithm,omitempty"`
	Scopes    string             `json:"scopes"`
}

// LifetimeSecs returns the token's total lifetime in seconds.
func (t *Token) LifetimeSecs() int {
	return t.ExpiresAt - t.CreatedAt
}

type HandleTokenFunc func(context.Context, *Token, *Grant) error
