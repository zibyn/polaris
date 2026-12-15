package login

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/login/direct"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/metrics"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	oidcop "github.com/zibyn/polaris/internal/oidc/provider"
	"github.com/zibyn/polaris/internal/oidcstore"
)

// configureOIDC wires the OIDC/OAuth provider: its endpoints, claims, grants
// and the hosted login callbacks the provider drives.
func (s *Service) configureOIDC(issuer string, d Deps) error {
	store := d.OIDC
	s.store = store
	store.Scopes = strings.Join([]string{goidc.ScopeOpenID.ID, goidc.ScopeOfflineAccess.ID, goidc.ScopePhone.ID, goidc.ScopeEmail.ID,
		goidc.ScopeProfile.ID, goidc.ScopeAddress.ID}, " ")
	op, err := oidcop.New(oidcop.Config{
		Issuer:              issuer,
		JWKS:                d.Keys.JWKS,
		IDTokenAlgs:         []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		GrantManager:        store,
		ClientManager:       store,
		AuthManager:         store,
		RefreshTokenManager: store,
		LogoutManager:       store,
		Scopes: []goidc.Scope{goidc.ScopeOpenID, goidc.ScopeOfflineAccess, goidc.ScopePhone, goidc.ScopeEmail, goidc.ScopeProfile,
			goidc.ScopeAddress},
		Claims: []string{goidc.ClaimPhoneNumber, goidc.ClaimPhoneNumberVerified, goidc.ClaimEmail, goidc.ClaimEmailVerified,
			goidc.ClaimName, goidc.ClaimGivenName, goidc.ClaimFamilyName, goidc.ClaimMiddleName, goidc.ClaimNickname,
			goidc.ClaimPreferredUsername, goidc.ClaimProfile, goidc.ClaimPicture, goidc.ClaimWebsite, goidc.ClaimGender,
			goidc.ClaimBirthdate, goidc.ClaimZoneInfo, goidc.ClaimLocale, goidc.ClaimUpdatedAt, goidc.ClaimAddress},
		AuthnMethods:         []goidc.AuthnMethod{goidc.AuthnMethodNone, goidc.AuthnMethodSecretBasic, goidc.AuthnMethodSecretPost, goidc.AuthnMethodPrivateKeyJWT},
		PrivateKeyJWTSigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256, goidc.SigAlgES256},
		// A jti is kept no longer than AccessTokenTTL + skew; accepting a
		// client assertion longer than that would let a cleaned-up jti be
		// replayed.
		JWTLifetimeSecs:                int(oidcstore.AccessTokenTTL / time.Second),
		ClientSecretVerifier:           oidcstore.VerifyClientSecret,
		JTIConsumer:                    store.ConsumeJTI,
		PKCEChallengeMethods:           []goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256},
		IssuerResponseParam:            true,
		AuthorizationChallengeEndpoint: direct.ChallengePath,
		AuthPolicies: []goidc.AuthnPolicy{goidc.NewPolicy("password",
			func(*http.Request, *goidc.AuthnSession, *goidc.Client) bool { return true },
			s.authenticate)},
		RefreshTokenRotation: true,
		// A User whose Roles were all taken away cannot renew forever.
		GrantHandler: func(ctx context.Context, typ goidc.GrantType, g *goidc.Grant) error {
			if typ != goidc.GrantRefreshToken {
				return nil
			}
			if ok, err := s.flow.MayUse(ctx, g.ClientID, g.Subject); err != nil || ok {
				return err
			}
			return goidc.NewError(goidc.ErrorCodeInvalidGrant, flow.ErrNoRole)
		},
		// Only an M2M Application advertises this grant; it mints a token for
		// the Application itself (ADR 0015).
		ClientCredentialsGrant: true,
		// Access tokens are JWTs and not stored: revoking one does nothing,
		// and they lapse within AccessTokenTTL.
		TokenRevocation: true,
		TokenOptions: func(context.Context, *goidc.Grant, *goidc.Client) goidc.TokenOptions {
			return goidc.NewJWTTokenOptions(goidc.SigAlgRS256, int(oidcstore.AccessTokenTTL/time.Second))
		},
		TokenClaims: s.audience,
		IDTokenClaims: func(ctx context.Context, g *goidc.Grant) map[string]any {
			claims := s.userClaims(ctx, g)
			claims[goidc.ClaimAuthTime] = g.Store[flow.StoreAuthTime]
			claims[goidc.ClaimAMR] = g.Store[flow.StoreAMR]
			// Back-Channel Logout names the Session by it.
			if sid, ok := g.Store[oidcstore.SessionKey].(string); ok {
				claims["sid"] = sid
			}
			return claims
		},
		UserInfoClaims: s.userClaims,
		LogoutPolicies: []goidc.LogoutPolicy{goidc.NewLogoutPolicy("session",
			func(*http.Request, *goidc.LogoutSession) bool { return true },
			s.logout)},
		HandlePostLogout: func(w http.ResponseWriter, r *http.Request, ls *goidc.LogoutSession) error {
			s.page(w, r, ls.UILocales, ls.ClientID, http.StatusOK, "message", "已退出登录")
			return nil
		},
		BackChannelLogout: true,
		TokenHandler:      countToken,
		ErrorRenderer:     s.renderError,
		ErrorHandler:      func(_ context.Context, err error) { slog.Info("oidc", "err", err) },
	})
	if err != nil {
		return err
	}
	s.op = op
	return nil
}

// clientCredentialsRules applies ADR 0015 to a client_credentials request:
// its scope is ignored (the token is for the Application's default API and
// grants nothing else), and the secret goes in the Authorization header, not
// the body — an M2M Application authenticates with client_secret_basic, or
// private_key_jwt once switched (ADR 0023), never client_secret_post.
// Only an m2m Application may use the grant, so the grant type alone
// identifies such a request, wherever the token endpoint ends up mounted.
func clientCredentialsRules(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost ||
			r.PostFormValue("grant_type") != string(goidc.GrantClientCredentials) {
			next.ServeHTTP(w, r)
			return
		}
		r.PostForm.Del("scope")
		if r.PostFormValue("client_secret") != "" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client_credentials requires client_secret_basic"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// audience makes an access token for the Application's default API, with the
// Roles held there (RFC 9068 §2.2.3.1), read as they stand now. A User's
// token carries the User's Roles; an M2M Application's carries its own
// (ADR 0015). It names the Session it was issued in as sid.
// ponytail: two PG reads per token; fold into Client if it shows up.
func (s *Service) audience(ctx context.Context, _ *goidc.Token, g *goidc.Grant) map[string]any {
	claims := map[string]any{}
	if sid, ok := g.Store[oidcstore.SessionKey].(string); ok {
		claims["sid"] = sid
	}
	app, err := s.q.Application(ctx, g.ClientID)
	if err != nil || !app.DefaultApi.Valid {
		return claims
	}
	claims[goidc.ClaimAudience] = app.DefaultApi.String
	var roles, entitlements []string
	if app.Type == "m2m" {
		r, err := s.q.ApplicationTokenRoles(ctx, sqlc.ApplicationTokenRolesParams{ClientID: app.ClientID, Api: app.DefaultApi.String})
		if err != nil {
			slog.Error("token roles", "err", err)
			return claims
		}
		roles, entitlements = r.Roles, r.Entitlements
	} else {
		r, err := s.q.TokenRoles(ctx, sqlc.TokenRolesParams{UserID: g.Subject, Api: app.DefaultApi.String})
		if err != nil {
			slog.Error("token roles", "err", err)
			return claims
		}
		roles, entitlements = r.Roles, r.Entitlements
	}
	if len(roles) > 0 {
		claims["roles"], claims["entitlements"] = roles, entitlements
	}
	return claims
}

type grantTypeKey struct{}

// withGrantType tells countToken which grant a token request is for: the
// token handler sees the Grant, which does not say.
func withGrantType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r = r.WithContext(context.WithValue(r.Context(), grantTypeKey{}, r.PostFormValue("grant_type")))
		}
		next.ServeHTTP(w, r)
	})
}

// countToken counts each access token issued, by grant type (ADR 0024).
func countToken(ctx context.Context, _ *goidc.Token, _ *goidc.Grant) error {
	if g, _ := ctx.Value(grantTypeKey{}).(string); g != "" {
		metrics.TokensIssued.WithLabelValues(g).Inc()
	}
	return nil
}

// withDevice lets the OIDC handlers record the request's device on the
// Session they refresh.
func withDevice(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(flow.DeviceContext(r)))
	})
}

// userClaims are the phone, email, profile and address claims the grant's
// scopes ask for, each only when it has a value; the username Identifier is
// the profile's preferred_username.
func (s *Service) userClaims(ctx context.Context, g *goidc.Grant) map[string]any {
	claims := map[string]any{}
	scopes := strings.Fields(g.Scopes)
	ids, err := s.q.UserIdentifiers(ctx, g.Subject)
	if err != nil {
		slog.Error("user claims", "err", err)
		return claims
	}
	for _, id := range ids {
		switch {
		case id.Kind == "phone" && slices.Contains(scopes, goidc.ScopePhone.ID):
			claims[goidc.ClaimPhoneNumber], claims[goidc.ClaimPhoneNumberVerified] = id.Value, true
		case id.Kind == "email" && slices.Contains(scopes, goidc.ScopeEmail.ID):
			claims[goidc.ClaimEmail], claims[goidc.ClaimEmailVerified] = id.Value, true
		case id.Kind == "username" && slices.Contains(scopes, goidc.ScopeProfile.ID):
			claims[goidc.ClaimPreferredUsername] = id.Value
		}
	}
	profileScope, addressScope := slices.Contains(scopes, goidc.ScopeProfile.ID), slices.Contains(scopes, goidc.ScopeAddress.ID)
	if !profileScope && !addressScope {
		return claims
	}
	p, err := s.profiles.Get(ctx, g.Subject)
	if err != nil {
		slog.Error("user claims: profile", "err", err)
		return claims
	}
	if addressScope && p.Address != nil {
		claims[goidc.ClaimAddress] = p.Address
	}
	if profileScope {
		p.Address = nil
		// Profile is named as the claims are: send its fields as they are.
		b, _ := json.Marshal(p)
		_ = json.Unmarshal(b, &claims)
	}
	return claims
}
