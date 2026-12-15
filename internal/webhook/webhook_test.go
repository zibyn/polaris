package webhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// The example from the Standard Webhooks specification.
func TestSignMatchesStandardWebhooks(t *testing.T) {
	got := sign([]byte("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"), "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Errorf("signature %s, want %s", got, want)
	}
}

// A logout delivery reads its sub and sid from the shared Go facts and
// sends a logout_token form post carrying them.
func TestLogoutRequestUsesFacts(t *testing.T) {
	pool := dbtest.Fresh(t)
	ctx := context.Background()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypt.NewKeyring(1, map[byte][]byte{1: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := oidcstore.NewKeys(pool, keyring).Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	s := New(pool, keyring, "https://issuer.example")
	req, err := s.request(ctx, sqlc.ClaimDeliveriesRow{
		ID: "d", ClientID: "rp", Kind: "logout", Url: "https://rp.example/logout",
		Payload: facts.Logout("ALICE", "s1").Payload(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ct := req.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q", ct)
	}
	if sig := req.Header.Get("webhook-signature"); sig != "" {
		t.Errorf("logout request signed as webhook: %q", sig)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(form.Get("logout_token"), ".")
	if len(parts) != 3 {
		t.Fatalf("logout_token = %q", form.Get("logout_token"))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "ALICE" || claims["sid"] != "s1" || claims["aud"] != "rp" || claims["iss"] != "https://issuer.example" {
		t.Errorf("logout token claims = %v", claims)
	}
}
