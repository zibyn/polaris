package joseutil_test

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/joseutil"
)

func TestKeyUsage(t *testing.T) {
	testCases := []struct {
		name string
		key  goidc.JSONWebKey
		want goidc.KeyUsage
	}{
		{
			name: "explicit_sig_use",
			key:  goidc.JSONWebKey{Use: "sig"},
			want: goidc.KeyUsageSignature,
		},
		{
			name: "rs256_algorithm",
			key:  goidc.JSONWebKey{Algorithm: string(goidc.SigAlgRS256)},
			want: goidc.KeyUsageSignature,
		},
		{
			name: "es256_algorithm",
			key:  goidc.JSONWebKey{Algorithm: string(goidc.SigAlgES256)},
			want: goidc.KeyUsageSignature,
		},
		{
			name: "ps256_algorithm",
			key:  goidc.JSONWebKey{Algorithm: string(goidc.SigAlgPS256)},
			want: goidc.KeyUsageSignature,
		},
		{
			name: "hs256_algorithm",
			key:  goidc.JSONWebKey{Algorithm: string(goidc.SigAlgHS256)},
			want: goidc.KeyUsageSignature,
		},
		{
			name: "unknown_algorithm",
			key:  goidc.JSONWebKey{Algorithm: "unknown"},
			want: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := joseutil.KeyUsage(tc.key)
			if got != tc.want {
				t.Errorf("KeyUsage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSign(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwk := goidc.JSONWebKey{KeyID: "key_id", Key: key.Public(), Algorithm: "RS256"}
	claims := map[string]any{"claim": "value"}

	jws, err := joseutil.Sign(claims, jose.SigningKey{Algorithm: "RS256", Key: key}, nil)
	if err != nil {
		t.Fatalf("unexpected error signing the claims: %v", err)
	}

	parsedJWS, err := jwt.ParseSigned(jws, []goidc.SignatureAlgorithm{goidc.SigAlgRS256})
	if err != nil {
		t.Fatalf("the jws is not valid: %v", err)
	}

	var parsedClaims map[string]any
	if err := parsedJWS.Claims(jwk.Public().Key, &parsedClaims); err != nil {
		t.Fatalf("the jws is not valid: %v", err)
	}
	if parsedClaims["claim"] != "value" {
		t.Errorf("claim = %v, want %s", parsedClaims["claim"], "value")
	}
}

func TestUnsigned(t *testing.T) {
	unsignedJWT := joseutil.Unsigned(map[string]any{"sub": "random_subject"}, nil)
	want := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJyYW5kb21fc3ViamVjdCJ9."
	if unsignedJWT != want {
		t.Errorf("unsignedJWT = %s, want %s", unsignedJWT, want)
	}
}

func TestIsJWS(t *testing.T) {
	testCases := []struct {
		jws      string
		expected bool
	}{
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", true},
		{"not a jwt", false},
		{"eyJhbGciOiJub25lIiwidHlwIjoiand0In0.eyJzdWIiOiJyYW5kb21fc3ViamVjdCJ9.", false},
	}

	for i, testCase := range testCases {
		t.Run(fmt.Sprintf("case %d", i), func(t *testing.T) {
			if got := joseutil.IsJWS(testCase.jws); got != testCase.expected {
				t.Errorf("IsJWS() = %t, want %t", got, testCase.expected)
			}
		})
	}
}
