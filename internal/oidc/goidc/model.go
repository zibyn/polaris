package goidc

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

type Configuration struct {
	Issuer                string               `json:"issuer"`
	AuthorizationEndpoint string               `json:"authorization_endpoint"`
	TokenEndpoint         string               `json:"token_endpoint"`
	UserInfoEndpoint      string               `json:"userinfo_endpoint"`
	JWKSEndpoint          string               `json:"jwks_uri,omitempty"`
	ResponseTypes         []ResponseType       `json:"response_types_supported,omitempty"`
	ResponseModes         []ResponseMode       `json:"response_modes_supported,omitempty"`
	GrantTypes            []GrantType          `json:"grant_types_supported,omitempty"`
	Scopes                []string             `json:"scopes_supported"`
	UserClaimsSupported   []string             `json:"claims_supported,omitempty"`
	ClaimTypesSupported   []ClaimType          `json:"claim_types_supported,omitempty"`
	SubIdentifierTypes    []SubIdentifierType  `json:"subject_types_supported,omitempty"`
	IDTokenSigAlgs        []SignatureAlgorithm `json:"id_token_signing_alg_values_supported"`
	UserInfoSigAlgs       []SignatureAlgorithm `json:"userinfo_signing_alg_values_supported,omitempty"`
	TokenAuthnMethods     []AuthnMethod        `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenAuthnSigAlgs     []SignatureAlgorithm `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	// RequestURIParamSupported is always false; Discovery defaults it to true when omitted.
	RequestURIParamSupported          bool                  `json:"request_uri_parameter_supported"`
	IssuerResponseParamEnabled        bool                  `json:"authorization_response_iss_parameter_supported,omitempty"`
	ClaimsParamEnabled                bool                  `json:"claims_parameter_supported,omitempty"`
	TokenRevocationEndpoint           string                `json:"revocation_endpoint,omitempty"`
	TokenRevocationAuthnMethods       []AuthnMethod         `json:"revocation_endpoint_auth_methods_supported,omitempty"`
	TokenRevocationAuthnSigAlgs       []SignatureAlgorithm  `json:"revocation_endpoint_auth_signing_alg_values_supported,omitempty"`
	ACRs                              []ACR                 `json:"acr_values_supported,omitempty"`
	DisplayValues                     []DisplayValue        `json:"display_values_supported,omitempty"`
	CodeChallengeMethods              []CodeChallengeMethod `json:"code_challenge_methods_supported,omitempty"`
	EndSessionEndpoint                string                `json:"end_session_endpoint,omitempty"`
	BackChannelLogoutSupported        bool                  `json:"backchannel_logout_supported,omitempty"`
	BackChannelLogoutSessionSupported bool                  `json:"backchannel_logout_session_supported,omitempty"`
	AuthorizationChallengeEndpoint    string                `json:"authorization_challenge_endpoint,omitempty"`
	OrganizationName                  string                `json:"organization_name,omitempty"`
	JWKS                              *JSONWebKeySet        `json:"jwks,omitempty"`
}

// ClientManager resolves clients that are not configured statically.
type ClientManager interface {
	// Client returns the client identified by id.
	// It must return [ErrNotFound] when the client does not exist.
	Client(context.Context, string) (*Client, error)
}

// GrantManager stores grants.
type GrantManager interface {
	SaveGrant(context.Context, *Grant) error
	// Grant returns the grant identified by id.
	// It must return [ErrNotFound] when the grant does not exist.
	Grant(context.Context, string) (*Grant, error)
}

// AuthManager stores authorization sessions and resolves grants by
// authorization code.
type AuthManager interface {
	SaveSession(context.Context, *AuthnSession) error
	// Session returns the authorization session identified by id.
	// It must return [ErrNotFound] when the session does not exist.
	Session(context.Context, string) (*AuthnSession, error)
	// GrantByAuthCode returns the grant associated with the authorization code.
	// It must return [ErrNotFound] when the grant does not exist.
	GrantByAuthCode(context.Context, string) (*Grant, error)
}

// RefreshTokenManager resolves grants by refresh token.
type RefreshTokenManager interface {
	// GrantByRefreshToken returns the grant associated with the refresh token.
	// It must return [ErrNotFound] when the grant does not exist.
	GrantByRefreshToken(context.Context, string) (*Grant, error)
}

type JWKSFunc func(context.Context) (JSONWebKeySet, error)

type GrantType string

const (
	GrantClientCredentials GrantType = "client_credentials"
	GrantAuthorizationCode GrantType = "authorization_code"
	GrantRefreshToken      GrantType = "refresh_token"
)

type ResponseType string

const (
	ResponseTypeCode ResponseType = "code"
)

func (rt ResponseType) Contains(responseType ResponseType) bool {
	return slices.Contains(strings.Split(string(rt), " "), string(responseType))
}

type ResponseMode string

const (
	ResponseModeQuery    ResponseMode = "query"
	ResponseModeFragment ResponseMode = "fragment"
	ResponseModeFormPost ResponseMode = "form_post"
	// Redirectless response modes. These are not part of the official specification,
	// so use them with caution and only in controlled or experimental environments.
)

func (rm ResponseMode) IsQuery() bool {
	return rm == ResponseModeQuery
}

type AuthnMethod string

const (
	AuthnMethodNone          AuthnMethod = "none"
	AuthnMethodSecretBasic   AuthnMethod = "client_secret_basic"
	AuthnMethodSecretPost    AuthnMethod = "client_secret_post"
	AuthnMethodPrivateKeyJWT AuthnMethod = "private_key_jwt"
)

type ClientAssertionType string

const (
	AssertionTypeJWTBearer ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec
)

type TokenType string

const (
	TokenTypeBearer TokenType = "Bearer"
)

const (
	ClaimTokenID             string = "jti"
	ClaimIssuer              string = "iss"
	ClaimSubject             string = "sub"
	ClaimAudience            string = "aud"
	ClaimClientID            string = "client_id"
	ClaimExpiry              string = "exp"
	ClaimIssuedAt            string = "iat"
	ClaimNotBefore           string = "nbf"
	ClaimScope               string = "scope"
	ClaimNonce               string = "nonce"
	ClaimAuthTime            string = "auth_time"
	ClaimAMR                 string = "amr"
	ClaimACR                 string = "acr"
	ClaimProfile             string = "profile"
	ClaimEmail               string = "email"
	ClaimEmailVerified       string = "email_verified"
	ClaimPhoneNumber         string = "phone_number"
	ClaimPhoneNumberVerified string = "phone_number_verified"
	ClaimAddress             string = "address"
	ClaimName                string = "name"
	ClaimWebsite             string = "website"
	ClaimZoneInfo            string = "zoneinfo"
	ClaimBirthdate           string = "birthdate"
	ClaimGender              string = "gender"
	ClaimPreferredUsername   string = "preferred_username"
	ClaimGivenName           string = "given_name"
	ClaimMiddleName          string = "middle_name"
	ClaimLocale              string = "locale"
	ClaimPicture             string = "picture"
	ClaimUpdatedAt           string = "updated_at"
	ClaimNickname            string = "nickname"
	ClaimFamilyName          string = "family_name"
	ClaimGrantID             string = "grant_id"
)

type KeyUsage string

const (
	KeyUsageSignature  KeyUsage = "sig"
	KeyUsageEncryption KeyUsage = "enc"
)

type CodeChallengeMethod string

const (
	CodeChallengeMethodSHA256 CodeChallengeMethod = "S256"
	CodeChallengeMethodPlain  CodeChallengeMethod = "plain"
)

// SubIdentifierType defines how the auth server provides subject
// identifiers to its clients.
// For more information,
// see: https://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes
type SubIdentifierType string

const (
	// SubIdentifierPublic makes the server provide the same subject
	// identifier to all clients.
	SubIdentifierPublic   SubIdentifierType = "public"
	SubIdentifierPairwise SubIdentifierType = "pairwise"
)

type ApplicationType string

const (
	ApplicationTypeWeb    ApplicationType = "web"
	ApplicationTypeNative ApplicationType = "native"
)

type Status string

const (
	StatusSuccess Status = "success"
	StatusPending Status = "pending"
	StatusFailure Status = "failure"
)

// AMR defines a type for authentication method references.
type AMR string

const (
	AMRFacialRecognition            AMR = "face"
	AMRFingerprint                  AMR = "fpt"
	AMRGeolocation                  AMR = "geo"
	AMRHardwareSecuredKey           AMR = "hwk"
	AMRIrisScan                     AMR = "iris"
	AMRMultipleFactor               AMR = "mfa"
	AMROneTimePassword              AMR = "otp"
	AMRPassword                     AMR = "pwd"
	AMRPersonalIdentificationNumber AMR = "pin"
	AMRRiskBased                    AMR = "rba"
	AMRSMS                          AMR = "sms"
	AMRSoftwareSecuredKey           AMR = "swk"
)

type DisplayValue string

const (
	DisplayValuePage  DisplayValue = "page"
	DisplayValuePopup DisplayValue = "popup"
	DisplayValueTouch DisplayValue = "touch"
	DisplayValueWAP   DisplayValue = "wap"
)

type PromptType string

const (
	PromptTypeNone          PromptType = "none"
	PromptTypeLogin         PromptType = "login"
	PromptTypeConsent       PromptType = "consent"
	PromptTypeSelectAccount PromptType = "select_account"
)

type ClaimType string

const (
	ClaimTypeNormal      ClaimType = "normal"
	ClaimTypeAggregated  ClaimType = "aggregated"
	ClaimTypeDistributed ClaimType = "distributed"
)

// ACR defines a type for authentication context references.
type ACR string

const (
	ACRNoAssuranceLevel      ACR = "0"
	ACRMaceIncommonIAPSilver ACR = "urn:mace:incommon:iap:silver"
	ACRMaceIncommonIAPBronze ACR = "urn:mace:incommon:iap:bronze"
)

type MiddlewareFunc func(next http.Handler) http.Handler

func ApplyMiddlewares(h http.Handler, middlewares ...MiddlewareFunc) http.Handler {
	for _, middleware := range middlewares {
		h = middleware(h)
	}
	return h
}

// RenderErrorFunc defines a function that will be called when errors
// during the authorization request cannot be handled.
type RenderErrorFunc func(http.ResponseWriter, *http.Request, error) error

type HandleErrorFunc func(context.Context, error)

type VerifyClientSecretFunc func(ctx context.Context, stored, presented string) error

var (
	ScopeOpenID        = NewScope("openid")
	ScopeProfile       = NewScope("profile")
	ScopeEmail         = NewScope("email")
	ScopePhone         = NewScope("phone")
	ScopeAddress       = NewScope("address")
	ScopeOfflineAccess = NewScope("offline_access")
)

// MatchScopeFunc defines a function executed to verify whether a requested
// scope is a match or not.
type MatchScopeFunc func(requestedScope string) bool

type Scope struct {
	// ID is the string representation of the scope.
	// Its value will be published as is in the openid configuration endpoint.
	ID string
	// Matches validates if a requested scope matches the current scope.
	Matches MatchScopeFunc
}

func (s Scope) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.ID)
}

// NewScope creates a scope where the validation logic is simple string comparison.
func NewScope(scope string) Scope {
	return Scope{
		ID: scope,
		Matches: func(requestedScope string) bool {
			return scope == requestedScope
		},
	}
}

// ConsumeJTIFunc defines a function to verify when a JTI is safe to use.
type ConsumeJTIFunc func(context.Context, string) error

// HTTPClientFunc defines a function that generates an HTTP client for performing
// requests.
// Note: Make sure to not enable automatic redirect-following, as some profiles
// require this behavior is disabled.
type HTTPClientFunc func(context.Context) *http.Client

type RefreshTokenShouldIssueFunc func(context.Context, *Client, *Grant) bool

// TokenOptionsFunc defines a function that returns token configuration and is
// executed when issuing access tokens.
type TokenOptionsFunc func(context.Context, *Grant, *Client) TokenOptions

// IDTokenClaimsFunc defines a function that returns additional claims to include
// in the ID token. It is called at ID token issuance time.
type IDTokenClaimsFunc func(context.Context, *Grant) map[string]any

// UserInfoClaimsFunc defines a function that returns additional claims to include
// in the userinfo response. It is called when the userinfo endpoint is requested.
type UserInfoClaimsFunc func(context.Context, *Grant) map[string]any

// TokenClaimsFunc defines a function that returns additional claims to include
// in JWT access tokens. It is called at access token issuance time.
type TokenClaimsFunc func(context.Context, *Token, *Grant) map[string]any

// TokenOptions defines a template for generating access tokens.
type TokenOptions struct {
	LifetimeSecs int
	JWTSigAlg    SignatureAlgorithm
}

func NewJWTTokenOptions(alg SignatureAlgorithm, lifetimeSecs int) TokenOptions {
	return TokenOptions{
		JWTSigAlg:    alg,
		LifetimeSecs: lifetimeSecs,
	}
}

// AuthnFunc executes the user authentication logic.
//
// If it returns [StatusSuccess], the flow will end successfully and the client
// will be granted the accesses the user consented.
//
// If it returns [StatusFailure] or an error the flow will end with failure and
// the client will be denied access.
//
// If it returns [StatusPending], the flow will be suspended so an interaction
// with the user via the user agent can happen, e.g. an HTML page is rendered to
// to gather user credentials.
// The flow can be resumed at the callback endpoint with the session callback ID.
type AuthnFunc func(http.ResponseWriter, *http.Request, *AuthnSession, *Client) (Status, error)

// SetupAuthnFunc is responsible for initiating the authentication session.
// It returns true when the policy is ready to execute and false for when the
// policy should be skipped.
type SetupAuthnFunc func(*http.Request, *AuthnSession, *Client) bool

// AuthnPolicy holds information on how to set up an authentication session and
// authenticate users.
type AuthnPolicy struct {
	ID           string
	Setup        SetupAuthnFunc
	Authenticate AuthnFunc
}

// NewPolicy creates an authentication policy that will be selected based on setUpFunc and that
// authenticates users with authnFunc.
func NewPolicy(id string, setupFunc SetupAuthnFunc, authnFunc AuthnFunc) AuthnPolicy {
	return AuthnPolicy{
		ID:           id,
		Authenticate: authnFunc,
		Setup:        setupFunc,
	}
}

type AuthorizationParameters struct {
	RequestURI              string              `json:"request_uri,omitempty"`
	RequestObject           string              `json:"request,omitempty"`
	RedirectURI             string              `json:"redirect_uri,omitempty"`
	ResponseMode            ResponseMode        `json:"response_mode,omitempty"`
	ResponseType            ResponseType        `json:"response_type,omitempty"`
	Scopes                  string              `json:"scope,omitempty"`
	State                   string              `json:"state,omitempty"`
	Nonce                   string              `json:"nonce,omitempty"`
	CodeChallenge           string              `json:"code_challenge,omitempty"`
	CodeChallengeMethod     CodeChallengeMethod `json:"code_challenge_method,omitempty"`
	Prompt                  PromptType          `json:"prompt,omitempty"`
	MaxAuthnAgeSecs         *int                `json:"max_age,omitempty"`
	Display                 DisplayValue        `json:"display,omitempty"`
	ACRValues               string              `json:"acr_values,omitempty"`
	Claims                  *ClaimsObject       `json:"claims,omitempty"`
	LoginHint               string              `json:"login_hint,omitempty"`
	LoginHintToken          string              `json:"login_hint_token,omitempty"`
	IDTokenHint             string              `json:"id_token_hint,omitempty"`
	ClientNotificationToken string              `json:"client_notification_token,omitempty"`
	BindingMessage          string              `json:"binding_message,omitempty"`
	RequestedExpiry         *int                `json:"requested_expiry,omitempty"`
	UILocales               string              `json:"ui_locales,omitempty"`
}

// Audiences is a list of strings that marshals as a single string when it
// contains exactly one element, and as a JSON array otherwise.
type Audiences []string

func (a *Audiences) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}

	var multi []string
	if err := json.Unmarshal(data, &multi); err != nil {
		return err
	}

	*a = multi
	return nil
}

func (a Audiences) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}

	return json.Marshal([]string(a))
}

type ClaimsObject struct {
	UserInfo map[string]ClaimObjectInfo `json:"userinfo"`
	IDToken  map[string]ClaimObjectInfo `json:"id_token"`
}

type ClaimObjectInfo struct {
	IsEssential bool     `json:"essential"`
	Value       string   `json:"value"`
	Values      []string `json:"values"`
}

type IsClientAllowedFunc func(context.Context, *Client) bool

type PairwiseSubjectFunc func(ctx context.Context, sub string, client *Client) string

type HandleSessionFunc func(context.Context, *AuthnSession, *Client) error

type LogoutParameters struct {
	IDTokenHint           string `json:"id_token_hint,omitempty"`
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri,omitempty"`
	State                 string `json:"state,omitempty"`
	UILocales             string `json:"ui_locales,omitempty"`
	LogoutHint            string `json:"logout_hint,omitempty"`
}

type HandleDefaultPostLogoutFunc func(http.ResponseWriter, *http.Request, *LogoutSession) error

type SetupLogoutFunc func(*http.Request, *LogoutSession) bool

type LogoutFunc func(http.ResponseWriter, *http.Request, *LogoutSession) (Status, error)

// LogoutPolicy holds information on how to set up a logout session and
// validate a logout request.
type LogoutPolicy struct {
	ID     string
	Setup  SetupLogoutFunc
	Logout LogoutFunc
}

func NewLogoutPolicy(id string, setupFunc SetupLogoutFunc, logoutFunc LogoutFunc) LogoutPolicy {
	return LogoutPolicy{
		ID:     id,
		Setup:  setupFunc,
		Logout: logoutFunc,
	}
}

type RandomFunc func(context.Context) string

type HandleClientFunc func(context.Context, *Client) error

type RenderFunc func(http.ResponseWriter, *http.Request) error

// IDToken represents a parsed and validated OpenID Connect ID Token.
type IDToken struct {
	Subject   string    `json:"sub"`
	Issuer    string    `json:"iss"`
	Audience  Audiences `json:"aud"`
	ExpiresAt int       `json:"exp"`
	IssuedAt  int       `json:"iat"`
	Nonce     string    `json:"nonce,omitempty"`
	// [OIDC Core §2] AuthTime is the time when the end-user authentication occurred.
	AuthTime         int            `json:"auth_time,omitempty"`
	ACR              ACR            `json:"acr,omitempty"`
	AMRs             []AMR          `json:"amr,omitempty"`
	AdditionalClaims map[string]any `json:"-"`
}

func (t *IDToken) UnmarshalJSON(data []byte) error {
	type idToken IDToken
	if err := json.Unmarshal(data, (*idToken)(t)); err != nil {
		return err
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	typ := reflect.TypeFor[idToken]()
	for i := range typ.NumField() {
		tag := typ.Field(i).Tag.Get("json")
		if name, _, _ := strings.Cut(tag, ","); name != "" && name != "-" {
			delete(raw, name)
		}
	}

	if len(raw) > 0 {
		t.AdditionalClaims = raw
	}

	return nil
}
