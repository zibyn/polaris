package provider

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/authorize"
	"github.com/zibyn/polaris/internal/oidc/internal/client"
	"github.com/zibyn/polaris/internal/oidc/internal/discovery"
	"github.com/zibyn/polaris/internal/oidc/internal/logout"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
	"github.com/zibyn/polaris/internal/oidc/internal/strutil"
	"github.com/zibyn/polaris/internal/oidc/internal/timeutil"
	"github.com/zibyn/polaris/internal/oidc/internal/token"
	"github.com/zibyn/polaris/internal/oidc/internal/userinfo"
)

type Provider struct {
	config oidc.Configuration
}

// Config is the complete configuration for a provider. It covers only the
// features Polaris uses: the authorization code grant (with PKCE, optional
// form_post response mode and claims parameter), refresh tokens, optional
// client credentials, token revocation, RP-initiated and back-channel logout,
// userinfo, discovery and JWKS.
type Config struct {
	Issuer      string
	JWKS        goidc.JWKSFunc
	IDTokenAlgs []goidc.SignatureAlgorithm

	// Managers are required. An in-memory implementation is not substituted.
	GrantManager        goidc.GrantManager
	ClientManager       goidc.ClientManager
	AuthManager         goidc.AuthManager
	RefreshTokenManager goidc.RefreshTokenManager
	LogoutManager       goidc.LogoutManager

	Scopes                 []goidc.Scope
	Claims                 []string
	ACRs                   []goidc.ACR
	DisplayValues          []goidc.DisplayValue
	SubjectIdentifierTypes []goidc.SubIdentifierType
	PairwiseSubjectFunc    goidc.PairwiseSubjectFunc
	ClientSecretVerifier   goidc.VerifyClientSecretFunc
	JTIConsumer            goidc.ConsumeJTIFunc

	AuthnMethods         []goidc.AuthnMethod
	PrivateKeyJWTSigAlgs []goidc.SignatureAlgorithm
	AuthPolicies         []goidc.AuthnPolicy
	// JWTLifetimeSecs is the longest client assertion lifetime accepted,
	// and the longest JWT lifetime JTI retention covers; default 600.
	JWTLifetimeSecs int

	PKCEChallengeMethods           []goidc.CodeChallengeMethod
	PKCERequired                   bool
	IssuerResponseParam            bool
	ClaimsParameter                bool
	FormPostResponseMode           bool
	AuthorizationChallengeEndpoint string
	ClientCredentialsGrant         bool
	RefreshTokenRotation           bool
	TokenRevocation                bool

	TokenOptions          goidc.TokenOptionsFunc
	TokenClaims           goidc.TokenClaimsFunc
	IDTokenClaims         goidc.IDTokenClaimsFunc
	UserInfoClaims        goidc.UserInfoClaimsFunc
	UserInfoSignatureAlgs []goidc.SignatureAlgorithm
	GrantHandler          goidc.HandleGrantFunc
	TokenHandler          goidc.HandleTokenFunc

	LogoutPolicies    []goidc.LogoutPolicy
	HandlePostLogout  goidc.HandleDefaultPostLogoutFunc
	BackChannelLogout bool

	ErrorRenderer goidc.RenderErrorFunc
	ErrorHandler  goidc.HandleErrorFunc
	HTTPClient    goidc.HTTPClientFunc
}

// New creates a new openid provider.
func New(cfg Config) (*Provider, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("issuer cannot be empty")
	}
	if cfg.JWKS == nil {
		return nil, errors.New("the jwks function cannot be empty")
	}
	if len(cfg.IDTokenAlgs) == 0 {
		return nil, errors.New("at least one ID token signature algorithm must be provided")
	}
	if cfg.GrantManager == nil {
		return nil, errors.New("the grant manager is required")
	}
	if cfg.ClientManager == nil {
		return nil, errors.New("the client manager is required")
	}
	if cfg.AuthManager == nil {
		return nil, errors.New("the auth manager is required")
	}
	if cfg.RefreshTokenManager == nil {
		return nil, errors.New("the refresh token manager is required")
	}
	if cfg.LogoutManager == nil {
		return nil, errors.New("the logout manager is required")
	}

	scopes := cfg.Scopes
	hasOpenID := false
	for _, scope := range scopes {
		if scope.ID == goidc.ScopeOpenID.ID {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		scopes = append(slices.Clone(scopes), goidc.ScopeOpenID)
	}

	subTypes := cfg.SubjectIdentifierTypes
	if len(subTypes) == 0 {
		subTypes = []goidc.SubIdentifierType{goidc.SubIdentifierPublic}
	}
	if slices.Contains(subTypes, goidc.SubIdentifierPairwise) && cfg.PairwiseSubjectFunc == nil {
		return nil, errors.New("a pairwise subject function is required when pairwise subject identifier type is enabled")
	}

	authnMethods := cfg.AuthnMethods
	if len(authnMethods) == 0 {
		authnMethods = []goidc.AuthnMethod{goidc.AuthnMethodSecretPost}
	}
	if slices.Contains(authnMethods, goidc.AuthnMethodPrivateKeyJWT) && len(cfg.PrivateKeyJWTSigAlgs) == 0 {
		return nil, errors.New("at least one signature algorithm is required for private_key_jwt")
	}
	if slices.Contains(cfg.PrivateKeyJWTSigAlgs, goidc.SigAlgNone) {
		return nil, errors.New("'none' algorithm is not allowed for private_key_jwt")
	}
	for _, alg := range cfg.PrivateKeyJWTSigAlgs {
		if strings.HasPrefix(string(alg), "HS") {
			return nil, errors.New("symmetric algorithms are not allowed for private_key_jwt authentication")
		}
	}

	if cfg.PKCERequired && len(cfg.PKCEChallengeMethods) == 0 {
		return nil, errors.New("at least one code challenge method is required for PKCE")
	}
	if cfg.UserInfoSignatureAlgs != nil && len(cfg.UserInfoSignatureAlgs) == 0 {
		return nil, errors.New("userinfo signature algorithms cannot be empty")
	}

	grantTypes := []goidc.GrantType{goidc.GrantAuthorizationCode, goidc.GrantRefreshToken}
	if cfg.ClientCredentialsGrant {
		grantTypes = append(grantTypes, goidc.GrantClientCredentials)
	}
	responseModes := []goidc.ResponseMode{goidc.ResponseModeQuery, goidc.ResponseModeFragment}
	if cfg.FormPostResponseMode {
		responseModes = append(responseModes, goidc.ResponseModeFormPost)
	}

	op := &Provider{
		config: oidc.Configuration{
			Host:                 cfg.Issuer,
			JWKSFunc:             cfg.JWKS,
			IDTokenDefaultSigAlg: cfg.IDTokenAlgs[0],
			IDTokenSigAlgs:       cfg.IDTokenAlgs,

			GrantManager:                    cfg.GrantManager,
			ClientManager:                   cfg.ClientManager,
			AuthManager:                     cfg.AuthManager,
			RefreshTokenManager:             cfg.RefreshTokenManager,
			LogoutManager:                   cfg.LogoutManager,
			Scopes:                          scopes,
			Claims:                          cfg.Claims,
			ClaimTypes:                      []goidc.ClaimType{goidc.ClaimTypeNormal},
			ACRs:                            cfg.ACRs,
			DisplayValues:                   cfg.DisplayValues,
			SubIdentifierTypeDefault:        subTypes[0],
			SubIdentifierTypes:              subTypes,
			PairwiseSubjectFunc:             cfg.PairwiseSubjectFunc,
			VerifyClientSecretFunc:          cfg.ClientSecretVerifier,
			ConsumeJTIFunc:                  cfg.JTIConsumer,
			AuthnMethods:                    authnMethods,
			AuthnMethodPrivateKeyJWTSigAlgs: cfg.PrivateKeyJWTSigAlgs,
			AuthPolicies:                    cfg.AuthPolicies,
			JWTLifetimeSecs:                 cfg.JWTLifetimeSecs,
			PKCEChallengeMethods:            cfg.PKCEChallengeMethods,
			GrantTypes:                      grantTypes,
			ResponseTypes:                   []goidc.ResponseType{goidc.ResponseTypeCode},
			ResponseModes:                   responseModes,
			IssuerRespParamEnabled:          cfg.IssuerResponseParam,
			ClaimsParamEnabled:              cfg.ClaimsParameter,
			AuthorizationChallengeEndpoint:  cfg.AuthorizationChallengeEndpoint,
			TokenOptionsFunc:                cfg.TokenOptions,
			TokenClaimsFunc:                 cfg.TokenClaims,
			IDTokenClaimsFunc:               cfg.IDTokenClaims,
			UserInfoClaimsFunc:              cfg.UserInfoClaims,
			UserInfoSigAlgs:                 cfg.UserInfoSignatureAlgs,
			HandleGrantFunc:                 cfg.GrantHandler,
			HandleTokenFunc:                 cfg.TokenHandler,
			LogoutEnabled:                   true,
			BackChannelLogoutEnabled:        cfg.BackChannelLogout,
			LogoutPolicies:                  cfg.LogoutPolicies,
			HandleDefaultPostLogoutFunc:     cfg.HandlePostLogout,
			RenderErrorFunc:                 cfg.ErrorRenderer,
			HandleErrorFunc:                 cfg.ErrorHandler,
			HTTPClientFunc:                  cfg.HTTPClient,
			RefreshTokenRotationEnabled:     cfg.RefreshTokenRotation,
			TokenRevocationEnabled:          cfg.TokenRevocation,
		},
	}

	if len(op.config.UserInfoSigAlgs) > 0 {
		op.config.UserInfoDefaultSigAlg = op.config.UserInfoSigAlgs[0]
	}
	if len(op.config.PKCEChallengeMethods) > 0 {
		op.config.PKCEEnabled = true
		op.config.PKCEDefaultChallengeMethod = op.config.PKCEChallengeMethods[0]
	}
	op.config.PKCERequired = cfg.PKCERequired
	if op.config.TokenRevocationEnabled && op.config.TokenRevocationIsClientAllowedFunc == nil {
		op.config.TokenRevocationIsClientAllowedFunc = func(context.Context, *goidc.Client) bool { return true }
	}

	op.applyDefaults()
	return op, nil
}

func (op *Provider) applyDefaults() {
	c := &op.config
	if c.VerifyClientSecretFunc == nil {
		c.VerifyClientSecretFunc = defaultVerifyClientSecretFunc
	}
	if c.ConsumeJTIFunc == nil {
		slog.Warn("JTIConsumer is not configured; JTI replay protection is disabled. Configure provider.Config.JTIConsumer for production use.")
		c.ConsumeJTIFunc = defaultConsumeJTIFunc
	}
	c.HandleErrorFunc = nonZeroOrDefault(c.HandleErrorFunc, goidc.HandleErrorFunc(defaultHandleErrorFunc))
	c.HandleGrantFunc = nonZeroOrDefault(c.HandleGrantFunc, goidc.HandleGrantFunc(defaultHandleGrantFunc))
	c.HandleTokenFunc = nonZeroOrDefault(c.HandleTokenFunc, goidc.HandleTokenFunc(defaultHandleTokenFunc))
	c.IDTokenClaimsFunc = nonZeroOrDefault(c.IDTokenClaimsFunc, goidc.IDTokenClaimsFunc(defaultIDTokenClaimsFunc))
	c.UserInfoClaimsFunc = nonZeroOrDefault(c.UserInfoClaimsFunc, goidc.UserInfoClaimsFunc(defaultUserInfoClaimsFunc))
	c.TokenClaimsFunc = nonZeroOrDefault(c.TokenClaimsFunc, goidc.TokenClaimsFunc(defaultTokenClaimsFunc))
	if c.HandleDefaultPostLogoutFunc == nil {
		c.HandleDefaultPostLogoutFunc = func(http.ResponseWriter, *http.Request, *goidc.LogoutSession) error { return nil }
	}
	c.HTTPClientFunc = nonZeroOrDefault(c.HTTPClientFunc, defaultHTTPClientFunc)
	c.TokenOptionsFunc = nonZeroOrDefault(c.TokenOptionsFunc, defaultTokenOptionsFunc(c.IDTokenDefaultSigAlg))
	c.IDTokenLifetimeSecs = nonZeroOrDefault(c.IDTokenLifetimeSecs, defaultIDTokenLifetimeSecs)
	c.JWTLifetimeSecs = nonZeroOrDefault(c.JWTLifetimeSecs, defaultJWTLifetimeSecs)
	c.JWKSEndpoint = nonZeroOrDefault(c.JWKSEndpoint, defaultEndpointJSONWebKeySet)
	c.TokenEndpoint = nonZeroOrDefault(c.TokenEndpoint, defaultEndpointToken)
	c.AuthorizationEndpoint = nonZeroOrDefault(c.AuthorizationEndpoint, defaultEndpointAuthorize)
	c.UserInfoEndpoint = nonZeroOrDefault(c.UserInfoEndpoint, defaultEndpointUserInfo)
	c.GrantIDFunc = nonZeroOrDefault(c.GrantIDFunc, defaultGrantIDFunc)
	c.JWTIDFunc = nonZeroOrDefault(c.JWTIDFunc, defaultJWTIDFunc)
	c.AuthSessionIDFunc = nonZeroOrDefault(c.AuthSessionIDFunc, defaultSessionIDFunc)
	c.AuthTimeoutSecs = nonZeroOrDefault(c.AuthTimeoutSecs, defaultAuthnSessionTimeoutSecs)
	c.AuthCodeLifetimeSecs = nonZeroOrDefault(c.AuthCodeLifetimeSecs, defaultAuthorizationCodeLifetimeSecs)
	c.AuthCodeFunc = nonZeroOrDefault(c.AuthCodeFunc, defaultAuthCodeFunc)
	c.RefreshTokenFunc = nonZeroOrDefault(c.RefreshTokenFunc, defaultRefreshTokenFunc)
	if c.TokenRevocationEnabled {
		c.TokenRevocationEndpoint = nonZeroOrDefault(c.TokenRevocationEndpoint, defaultEndpointTokenRevocation)
		c.TokenRevocationIsClientAllowedFunc = nonZeroOrDefault(c.TokenRevocationIsClientAllowedFunc, goidc.IsClientAllowedFunc(defaultTokenRevocationIsClientAllowedFunc))
	}
	c.LogoutEndpoint = nonZeroOrDefault(c.LogoutEndpoint, defaultEndpointEndSession)
	c.LogoutSessionTimeoutSecs = nonZeroOrDefault(c.LogoutSessionTimeoutSecs, defaultLogoutSessionTimeoutSecs)
	c.LogoutSessionIDFunc = nonZeroOrDefault(c.LogoutSessionIDFunc, defaultSessionIDFunc)
}

// Handler returns an HTTP handler with all the logic defined for the openid provider.
func (op *Provider) Handler(middlewares ...goidc.MiddlewareFunc) http.Handler {
	mux := http.NewServeMux()
	op.RegisterRoutes(mux, middlewares...)
	return mux
}

func (op Provider) RegisterRoutes(mux *http.ServeMux, middlewares ...goidc.MiddlewareFunc) {
	middlewares = append(middlewares, cacheControlMiddleware)
	discovery.RegisterHandlers(mux, &op.config, middlewares...)
	token.RegisterHandlers(mux, &op.config, middlewares...)
	authorize.RegisterHandlers(mux, &op.config, middlewares...)
	userinfo.RegisterHandlers(mux, &op.config, middlewares...)
	logout.RegisterHandlers(mux, &op.config, middlewares...)
}

// ChallengeClient authenticates the client of an authorization challenge
// request as the token endpoint would, and checks the scopes and PKCE it
// asks for, as the authorization endpoint would.
func (op *Provider) ChallengeClient(w http.ResponseWriter, r *http.Request, params goidc.AuthorizationParameters) (*goidc.Client, error) {
	ctx := oidc.NewHTTPContext(w, r, &op.config)
	c, err := client.Authenticated(ctx, client.AuthnContextToken)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(c.GrantTypes, goidc.GrantAuthorizationCode) {
		return nil, goidc.NewError(goidc.ErrorCodeUnauthorizedClient, "the client may not use the authorization_code grant")
	}
	for s := range strings.FieldsSeq(params.Scopes) {
		scope, ok := ctx.Scope(s)
		if !ok || !slices.Contains(strings.Fields(c.ScopeIDs), scope.ID) {
			return nil, goidc.NewError(goidc.ErrorCodeInvalidScope, "scope "+s+" is not allowed")
		}
	}
	if params.CodeChallenge == "" {
		if c.IsPublic() {
			return nil, goidc.NewError(goidc.ErrorCodeInvalidRequest, "code_challenge is required")
		}
	} else if !slices.Contains(op.config.PKCEChallengeMethods, params.CodeChallengeMethod) {
		return nil, goidc.NewError(goidc.ErrorCodeInvalidRequest, "code_challenge_method is not supported")
	}
	return c, nil
}

// IssueAuthCode completes an authorization challenge for sub: it creates the
// grant /authorize would after a login, and returns its authorization code,
// redeemable at the token endpoint without a redirect_uri.
func (op *Provider) IssueAuthCode(ctx context.Context, c *goidc.Client, sub string, params goidc.AuthorizationParameters, store map[string]any) (string, error) {
	oidcCtx := oidc.NewContext(ctx, &op.config)
	grant, err := token.NewGrant(oidcCtx, c, token.GrantOptions{
		Type:              goidc.GrantAuthorizationCode,
		Subject:           sub,
		ClientID:          c.ID,
		Scopes:            params.Scopes,
		AuthCode:          oidcCtx.AuthCode(),
		AuthCodeExpiresAt: timeutil.TimestampNow() + oidcCtx.AuthCodeLifetimeSecs,
		AuthParams:        params,
		Store:             store,
	})
	if err != nil {
		return "", err
	}
	return grant.AuthCode, nil
}

func nonZeroOrDefault[T any](s1 T, s2 T) T {
	isNil := func(i any) bool {
		return i == nil
	}
	if isNil(s1) || reflect.ValueOf(s1).IsZero() {
		return s2
	}
	return s1
}

const (
	defaultAuthnSessionTimeoutSecs       = 1800 // 30 minutes.
	defaultIDTokenLifetimeSecs           = 600
	defaultTokenLifetimeSecs             = 300
	defaultJWTLifetimeSecs               = 600
	defaultLogoutSessionTimeoutSecs      = 1800 // 30 minutes.
	defaultAuthorizationCodeLifetimeSecs = 60
	defaultEndpointJSONWebKeySet         = "/jwks"
	defaultEndpointAuthorize             = "/authorize"
	defaultEndpointToken                 = "/token"
	defaultEndpointUserInfo              = "/userinfo"
	defaultEndpointTokenRevocation       = "/revoke"
	defaultEndpointEndSession            = "/logout"
)

func defaultTokenOptionsFunc(alg goidc.SignatureAlgorithm) goidc.TokenOptionsFunc {
	return func(_ context.Context, _ *goidc.Grant, _ *goidc.Client) goidc.TokenOptions {
		return goidc.NewJWTTokenOptions(alg, defaultTokenLifetimeSecs)
	}
}

func defaultRefreshTokenFunc(_ context.Context) string {
	return strutil.Random(100)
}

func defaultHTTPClientFunc(_ context.Context) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 5 * time.Second
	transport.TLSHandshakeTimeout = 5 * time.Second
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func defaultAuthCodeFunc(_ context.Context) string {
	return strutil.Random(30)
}

func defaultVerifyClientSecretFunc(_ context.Context, stored, presented string) error {
	if subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) != 1 {
		return errors.New("invalid client secret")
	}
	return nil
}

func defaultConsumeJTIFunc(context.Context, string) error {
	return nil
}

func defaultTokenRevocationIsClientAllowedFunc(context.Context, *goidc.Client) bool {
	return false
}

func defaultHandleErrorFunc(context.Context, error) {}

func defaultHandleGrantFunc(context.Context, goidc.GrantType, *goidc.Grant) error {
	return nil
}

func defaultHandleTokenFunc(context.Context, *goidc.Token, *goidc.Grant) error {
	return nil
}

func defaultIDTokenClaimsFunc(context.Context, *goidc.Grant) map[string]any {
	return nil
}

func defaultUserInfoClaimsFunc(context.Context, *goidc.Grant) map[string]any {
	return nil
}

func defaultTokenClaimsFunc(context.Context, *goidc.Token, *goidc.Grant) map[string]any {
	return nil
}

func defaultGrantIDFunc(_ context.Context) string {
	return rand.Text()
}

func defaultJWTIDFunc(_ context.Context) string {
	return rand.Text()
}

func defaultSessionIDFunc(_ context.Context) string {
	return rand.Text()
}

func cacheControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}
