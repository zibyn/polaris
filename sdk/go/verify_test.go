package polaris_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	polaris "github.com/zibyn/polaris/sdk/go"
)

type accessTokenVectors struct {
	Issuer   string             `json:"issuer"`
	Audience string             `json:"audience"`
	JWKS     jose.JSONWebKeySet `json:"jwks"`
	Cases    []struct {
		Name    string   `json:"name"`
		Token   string   `json:"token"`
		Require []string `json:"require"`
		Expect  struct {
			Status int `json:"status"`
			Claims *struct {
				Sub          string   `json:"sub"`
				ClientID     string   `json:"client_id"`
				Entitlements []string `json:"entitlements"`
			} `json:"claims"`
		} `json:"expect"`
	} `json:"cases"`
}

func newVerifier(t *testing.T, op *fakeOP) *polaris.Verifier {
	t.Helper()
	v, err := polaris.NewVerifier(context.Background(), op.URL, api)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// call sends token (if any) to a handler guarded by Require(entitlements...).
func call(v *polaris.Verifier, token string, entitlements ...string) (int, *polaris.Claims) {
	var got *polaris.Claims
	h := v.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = polaris.FromContext(r.Context())
	}), entitlements...)
	req := httptest.NewRequest("GET", "/orders", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, got
}

func TestAccessTokenVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/access-token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors accessTokenVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	startFakeOPWithJWKS(t, vectors.Issuer, vectors.JWKS)
	v, err := polaris.NewVerifier(context.Background(), vectors.Issuer, vectors.Audience)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			code, claims := call(v, tc.Token, tc.Require...)
			if code != tc.Expect.Status {
				t.Fatalf("status %d, want %d", code, tc.Expect.Status)
			}
			if tc.Expect.Status != http.StatusOK {
				return
			}
			want := tc.Expect.Claims
			if want == nil || claims == nil {
				t.Fatalf("claims %v, want %+v", claims, want)
			}
			if claims.Sub != want.Sub || claims.ClientID != want.ClientID ||
				!slices.Equal(claims.Entitlements, want.Entitlements) {
				t.Fatalf("claims %+v, want %+v", *claims, *want)
			}
		})
	}
}

func TestNewKeyIsFetchedAfterRotation(t *testing.T) {
	op := startFakeOP(t)
	v := newVerifier(t, op)
	if code, _ := call(v, op.accessToken(t, nil)); code != 200 { // caches k1
		t.Fatalf("before rotation: code %d", code)
	}
	op.rotate(t)
	if code, _ := call(v, op.accessToken(t, nil)); code != 200 {
		t.Fatalf("after rotation: code %d", code)
	}
}

func TestLogoutToken(t *testing.T) {
	op := startFakeOP(t)
	v := newVerifier(t, op)
	lt, err := v.VerifyLogoutToken(context.Background(), clientID, op.logoutToken(t, nil))
	if err != nil || lt.Sub != "user-1" || lt.Sid != "sess-1" {
		t.Fatalf("valid: %+v, %v", lt, err)
	}
	for name, set := range map[string]map[string]any{
		"wrong aud":     {"aud": "other-app"},
		"wrong typ":     {"typ": "JWT"},
		"expired":       {"exp": time.Now().Unix() - 60},
		"no events":     {"events": nil},
		"other event":   {"events": map[string]any{"https://example.com/other": map[string]any{}}},
		"event not obj": {"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": "x"}},
		"no sid":        {"sid": nil},
		"no sub":        {"sub": nil},
		"with nonce":    {"nonce": "n"},
		"no jti":        {"jti": nil},
	} {
		if _, err := v.VerifyLogoutToken(context.Background(), clientID, op.logoutToken(t, set)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := v.VerifyLogoutToken(context.Background(), clientID, op.accessToken(t, map[string]any{"aud": clientID})); err == nil {
		t.Error("access token accepted as logout token")
	}
}
