package login

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/twofactor"
)

// A pending login keeps one Step, serialized as a string; the old booleans
// are gone and are not written beside it.
func TestPendingStoresOneStep(t *testing.T) {
	for _, c := range []struct {
		what flow.Step
		want string
	}{
		{flow.StepTwoFactor, "two_factor"},
		{flow.StepSetPassword, "password"},
	} {
		p := flow.NewPending("u1", time.Unix(100, 0), []string{"pwd"}, "password", c.what)
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got["step"] != c.want {
			t.Errorf("%v: step field = %v, want %q (json %s)", c.what, got["step"], c.want, b)
		}
		for _, old := range []string{"totp", "password"} {
			if _, ok := got[old]; ok {
				t.Errorf("%v: legacy field %q still stored (json %s)", c.what, old, b)
			}
		}
	}
}

// The hosted page's pending login survives the AuthnSession store's trip
// through JSON, failures included.
func TestPendingOfRoundTrip(t *testing.T) {
	p := flow.NewPending("u1", time.Unix(100, 0), []string{"pwd"}, "password", flow.StepTwoFactor)
	p.Session = "s1"
	if p.Missed() {
		t.Fatal("first miss ended the login")
	}
	b, err := json.Marshal(map[string]any{storePending: p})
	if err != nil {
		t.Fatal(err)
	}
	as := &goidc.AuthnSession{}
	if err := json.Unmarshal(b, &as.Store); err != nil {
		t.Fatal(err)
	}
	got := pendingOf(as)
	if got == nil || got.Sub != "u1" || got.Session != "s1" || got.Step != flow.StepTwoFactor || got.Failures != 1 ||
		!got.AuthTime().Equal(time.Unix(100, 0)) || !slices.Equal(got.AMR, []string{"pwd"}) || got.Method != "password" {
		t.Fatalf("pendingOf = %+v", got)
	}
	for range twofactor.SecondStepTries - 2 {
		if got.Missed() {
			t.Fatal("ended before twofactor.SecondStepTries")
		}
	}
	if !got.Missed() {
		t.Fatal("twofactor.SecondStepTries misses did not end the login")
	}
	if pendingOf(&goidc.AuthnSession{Store: map[string]any{"other": 1}}) != nil {
		t.Fatal("pending without one")
	}
}
