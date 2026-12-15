package goidc_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/zibyn/polaris/internal/oidc/goidc"
)

func TestResponseTypeContains(t *testing.T) {
	testCases := []struct {
		name     string
		rt       goidc.ResponseType
		contains goidc.ResponseType
		want     bool
	}{
		{"code in code", goidc.ResponseTypeCode, goidc.ResponseTypeCode, true},
		{"id_token not in code", goidc.ResponseTypeCode, goidc.ResponseType("id_token"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rt.Contains(tc.contains); got != tc.want {
				t.Errorf("Contains(%s) = %t, want %t", tc.contains, got, tc.want)
			}
		})
	}
}

func TestResponseModeIsQuery(t *testing.T) {
	testCases := []struct {
		rm   goidc.ResponseMode
		want bool
	}{
		{goidc.ResponseModeQuery, true},
		{goidc.ResponseModeFragment, false},
		{goidc.ResponseModeFormPost, false},
	}

	for _, tc := range testCases {
		t.Run(string(tc.rm), func(t *testing.T) {
			if got := tc.rm.IsQuery(); got != tc.want {
				t.Errorf("IsQuery() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestNewScope(t *testing.T) {
	// Given.
	scope := goidc.NewScope("openid")

	// Then.
	if scope.ID != "openid" {
		t.Errorf("ID = %s, want openid", scope.ID)
	}
	if !scope.Matches("openid") {
		t.Error("Matches(\"openid\") = false, want true")
	}
	if scope.Matches("profile") {
		t.Error("Matches(\"profile\") = true, want false")
	}
}

func TestNewJWTTokenOptions(t *testing.T) {
	// When.
	opts := goidc.NewJWTTokenOptions(goidc.SigAlgRS256, 3600)

	// Then.
	if opts.JWTSigAlg != goidc.SigAlgRS256 {
		t.Errorf("JWTSigAlg = %s, want %s", opts.JWTSigAlg, goidc.SigAlgRS256)
	}
	if opts.LifetimeSecs != 3600 {
		t.Errorf("LifetimeSecs = %d, want 3600", opts.LifetimeSecs)
	}
}

// TestClaimsObjectEssentials verifies extraction of essential claims
// (OIDC Core §5.5.1).
func TestApplyMiddlewares(t *testing.T) {
	// Given.
	var order []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order = append(order, "handler")
	})
	mw1 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "mw1")
			next.ServeHTTP(w, r)
		})
	}
	mw2 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "mw2")
			next.ServeHTTP(w, r)
		})
	}

	// When.
	h := goidc.ApplyMiddlewares(handler, mw1, mw2)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	// Then.
	// Middlewares wrap in order, so mw2 is outermost.
	want := []string{"mw2", "mw1", "handler"}
	if diff := cmp.Diff(order, want); diff != "" {
		t.Error(diff)
	}
}

// TestErrorCodeStatusCode verifies HTTP status codes for OAuth 2.0 error codes
// (RFC 6749 §5.2).
func TestErrorCodeStatusCode(t *testing.T) {
	testCases := []struct {
		code goidc.ErrorCode
		want int
	}{
		{goidc.ErrorCodeAccessDenied, http.StatusForbidden},
		{goidc.ErrorCodeInvalidClient, http.StatusUnauthorized},
		{goidc.ErrorCodeInvalidToken, http.StatusUnauthorized},
		{goidc.ErrorCodeUnauthorizedClient, http.StatusUnauthorized},
		{goidc.ErrorCodeInternalError, http.StatusInternalServerError},
		{goidc.ErrorCodeInvalidRequest, http.StatusBadRequest},
		{goidc.ErrorCodeInvalidGrant, http.StatusBadRequest},
		{goidc.ErrorCodeInvalidScope, http.StatusBadRequest},
		{goidc.ErrorCodeUnsupportedGrantType, http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(string(tc.code), func(t *testing.T) {
			if got := tc.code.StatusCode(); got != tc.want {
				t.Errorf("StatusCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestErrorStatusCode_CustomOverride verifies that WithStatusCode overrides the
// default status code derived from the error code.
func TestErrorStatusCode_CustomOverride(t *testing.T) {
	// Given.
	err := goidc.NewError(goidc.ErrorCodeInvalidRequest, "bad request").
		WithStatusCode(http.StatusConflict)

	// When.
	got := err.StatusCode()

	// Then.
	if got != http.StatusConflict {
		t.Errorf("StatusCode() = %d, want %d", got, http.StatusConflict)
	}
}

// TestErrorUnwrap verifies that WrapError properly chains errors for use with
// errors.Is/errors.As.
func TestErrorUnwrap(t *testing.T) {
	// Given.
	inner := errors.New("database connection failed")
	err := goidc.WrapError(goidc.ErrorCodeInternalError, "internal error", inner)

	// Then.
	if !errors.Is(err, inner) {
		t.Error("errors.Is should find the wrapped error")
	}
}

// TestErrorMarshalJSON verifies that Error serializes according to RFC 6749 §5.2.
func TestErrorMarshalJSON(t *testing.T) {
	// Given.
	err := goidc.NewError(goidc.ErrorCodeInvalidRequest, "missing parameter").
		WithURI("https://example.com/error")

	// When.
	data, jsonErr := json.Marshal(err)
	if jsonErr != nil {
		t.Fatalf("unexpected error: %v", jsonErr)
	}

	// Then.
	var result map[string]string
	if unmarshalErr := json.Unmarshal(data, &result); unmarshalErr != nil {
		t.Fatalf("unexpected error: %v", unmarshalErr)
	}

	want := map[string]string{
		"error":             "invalid_request",
		"error_description": "missing parameter",
		"error_uri":         "https://example.com/error",
	}
	if diff := cmp.Diff(result, want, cmpopts.EquateEmpty()); diff != "" {
		t.Error(diff)
	}
}
