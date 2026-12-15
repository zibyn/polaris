package oidc

import "github.com/zibyn/polaris/internal/oidc/goidc"

type Configuration struct {
	GrantManager goidc.GrantManager
	// Host is the domain where the server runs. This value will be used as the
	// authorization server issuer.
	Host string

	AuthManager          goidc.AuthManager
	AuthTimeoutSecs      int
	AuthCodeFunc         goidc.RandomFunc
	AuthCodeLifetimeSecs int
	AuthSessionIDFunc    goidc.RandomFunc

	// JWKSFunc retrieves the server's JWKS.
	// The returned JWKS must include private keys for signing.
	JWKSFunc goidc.JWKSFunc

	HandleGrantFunc    goidc.HandleGrantFunc
	HandleTokenFunc    goidc.HandleTokenFunc
	IDTokenClaimsFunc  goidc.IDTokenClaimsFunc
	UserInfoClaimsFunc goidc.UserInfoClaimsFunc
	TokenClaimsFunc    goidc.TokenClaimsFunc
	AuthPolicies       []goidc.AuthnPolicy
	Scopes             []goidc.Scope
	GrantTypes         []goidc.GrantType
	ResponseTypes      []goidc.ResponseType
	ResponseModes      []goidc.ResponseMode
	GrantIDFunc        goidc.RandomFunc
	ACRs               []goidc.ACR
	DisplayValues      []goidc.DisplayValue
	// Claims defines the user claims that can be returned in the userinfo endpoint or in ID tokens.
	// This will be published in the /.well-known/openid-configuration endpoint.
	Claims                   []string
	ClaimTypes               []goidc.ClaimType
	SubIdentifierTypeDefault goidc.SubIdentifierType
	SubIdentifierTypes       []goidc.SubIdentifierType
	PairwiseSubjectFunc      goidc.PairwiseSubjectFunc
	ClientManager            goidc.ClientManager
	StaticClients            []*goidc.Client
	// IssuerRespParamEnabled indicates if the "iss" parameter will be
	// returned when redirecting the user back to the client application.
	IssuerRespParamEnabled bool
	// ClaimsParamEnabled informs the clients whether the server accepts
	// the "claims" parameter.
	// This will be published in the /.well-known/openid-configuration endpoint.
	ClaimsParamEnabled bool
	RenderErrorFunc    goidc.RenderErrorFunc
	HandleErrorFunc    goidc.HandleErrorFunc

	AuthnMethods                    []goidc.AuthnMethod
	AuthnMethodPrivateKeyJWTSigAlgs []goidc.SignatureAlgorithm

	TokenEndpoint          string
	TokenOptionsFunc       goidc.TokenOptionsFunc
	VerifyClientSecretFunc goidc.VerifyClientSecretFunc

	JWKSEndpoint          string
	AuthorizationEndpoint string
	EndpointPrefix        string

	UserInfoEndpoint      string
	UserInfoDefaultSigAlg goidc.SignatureAlgorithm
	UserInfoSigAlgs       []goidc.SignatureAlgorithm

	IDTokenDefaultSigAlg goidc.SignatureAlgorithm
	IDTokenSigAlgs       []goidc.SignatureAlgorithm
	// IDTokenLifetimeSecs defines the expiry time of ID tokens.
	IDTokenLifetimeSecs int

	JWTLifetimeSecs   int
	JWTLeewayTimeSecs int
	JWTIDFunc         goidc.RandomFunc

	TokenRevocationEnabled             bool
	TokenRevocationEndpoint            string
	TokenRevocationIsClientAllowedFunc goidc.IsClientAllowedFunc

	RefreshTokenManager         goidc.RefreshTokenManager
	RefreshTokenFunc            goidc.RandomFunc
	RefreshTokenRotationEnabled bool
	RefreshTokenLifetimeSecs    int

	PKCEEnabled                bool
	PKCERequired               bool
	PKCEDefaultChallengeMethod goidc.CodeChallengeMethod
	PKCEChallengeMethods       []goidc.CodeChallengeMethod

	HTTPClientFunc goidc.HTTPClientFunc
	ConsumeJTIFunc goidc.ConsumeJTIFunc

	ErrorURI string

	// AuthorizationChallengeEndpoint, if set, is published in discovery; the
	// endpoint itself is served outside the provider, which only lends it
	// client authentication and code issuance.
	AuthorizationChallengeEndpoint string

	LogoutEnabled               bool
	BackChannelLogoutEnabled    bool
	LogoutEndpoint              string
	LogoutManager               goidc.LogoutManager
	LogoutSessionTimeoutSecs    int
	LogoutPolicies              []goidc.LogoutPolicy
	LogoutSessionIDFunc         goidc.RandomFunc
	HandleDefaultPostLogoutFunc goidc.HandleDefaultPostLogoutFunc
}
