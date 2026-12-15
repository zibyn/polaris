package goidc

// AuthnSession is a short lived session that holds information about
// authorization requests.
// It can be interacted with so to implement more sophisticated user
// authentication flows.
type AuthnSession struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	// Subject is the user identifier.
	//
	// This value must be informed during the authentication flow.
	Subject string `json:"sub"`
	// [RFC 7662 §2.2] Username is a human-readable identifier for the resource owner.
	// When set during the authentication flow, it is propagated to the resulting
	// grant and returned in the introspection response.
	Username string `json:"username,omitempty"`
	ClientID string `json:"client_id"`
	// PolicyID is the id of the authentication policy used to authenticate
	// the user.
	PolicyID string `json:"policy_id,omitempty"`

	// GrantedScopes is the scopes the client will be granted access once the
	// access token is generated.
	GrantedScopes string `json:"granted_scopes,omitempty"`
	// Store allows storing additional information between interactions.
	Store             map[string]any `json:"store,omitempty"`
	ExpiresAt         int            `json:"expires_at"`
	CreatedAt         int            `json:"created_at"`
	IDTokenHintClaims *IDToken       `json:"id_token_hint_claims,omitempty"`
	AuthorizationParameters
}
