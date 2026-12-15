package goidc

type Client struct {
	ID              string `json:"id"`
	Secret          string `json:"secret,omitempty"`
	SecretExpiresAt int    `json:"secret_expires_at,omitempty"`
	CreatedAt       int    `json:"created_at,omitempty"`
	ExpiresAt       int    `json:"expires_at,omitempty"`
	cachedJWKS      *JSONWebKeySet
	ClientMeta
}

func (c *Client) IsPublic() bool {
	return c.TokenAuthnMethod == AuthnMethodNone
}

func (c *Client) CachedJWKS() *JSONWebKeySet {
	return c.cachedJWKS
}

func (c *Client) CacheJWKS(jwks *JSONWebKeySet) {
	c.cachedJWKS = jwks
}

type ClientMeta struct {
	Name              string          `json:"client_name,omitempty"`
	ApplicationType   ApplicationType `json:"application_type,omitempty"`
	LogoURI           string          `json:"logo_uri,omitempty"`
	Contacts          []string        `json:"contacts,omitempty"`
	PolicyURI         string          `json:"policy_uri,omitempty"`
	TermsOfServiceURI string          `json:"tos_uri,omitempty"`
	RedirectURIs      []string        `json:"redirect_uris,omitempty"`
	GrantTypes        []GrantType     `json:"grant_types"`
	ResponseTypes     []ResponseType  `json:"response_types"`
	JWKSURI           string          `json:"jwks_uri,omitempty"`
	JWKS              *JSONWebKeySet  `json:"jwks,omitempty"`
	// ScopeIDs contains the scopes available to the client separated by spaces.
	ScopeIDs                   string             `json:"scope,omitempty"`
	SubIdentifierType          SubIdentifierType  `json:"subject_type,omitempty"`
	SectorIdentifierURI        string             `json:"sector_identifier_uri,omitempty"`
	IDTokenSigAlg              SignatureAlgorithm `json:"id_token_signed_response_alg,omitempty"`
	UserInfoSigAlg             SignatureAlgorithm `json:"userinfo_signed_response_alg,omitempty"`
	TokenAuthnMethod           AuthnMethod        `json:"token_endpoint_auth_method"`
	TokenAuthnSigAlg           SignatureAlgorithm `json:"token_endpoint_auth_signing_alg,omitempty"`
	TokenRevocationAuthnMethod AuthnMethod        `json:"revocation_endpoint_auth_method,omitempty"`
	TokenRevocationAuthnSigAlg SignatureAlgorithm `json:"revocation_endpoint_auth_signing_alg,omitempty"`
	DefaultMaxAgeSecs          *int               `json:"default_max_age,omitempty"`
	DefaultACRValues           string             `json:"default_acr_values,omitempty"`
	OrganizationName           string             `json:"organization_name,omitempty"`
	PostLogoutRedirectURIs     []string           `json:"post_logout_redirect_uris,omitempty"`
	DisplayName                string             `json:"display_name,omitempty"`
	Description                string             `json:"description,omitempty"`
	Keywords                   []string           `json:"keywords,omitempty"`
	InformationURI             string             `json:"information_uri,omitempty"`
	OrganizationURI            string             `json:"organization_uri,omitempty"`
	// CustomAttributes holds any additional dynamic attributes a client may
	// provide during registration.
	// These attributes allow clients to extend their metadata beyond the
	// predefined fields (e.g., client_name, logo_uri).
	// During DCR, any attributes that are not explicitly defined in the struct
	// will be captured here.
	// These additional fields are flattened in the DCR response, meaning
	// they are merged directly into the JSON response alongside standard fields.
	CustomAttributes map[string]any `json:"custom_attributes,omitempty"`
}
