package login

import (
	"testing"

	"github.com/zibyn/polaris/internal/login/flow"
)

// A follow-instance Application admits any Session but offers only what the
// instance has on; one with its own set does both only within it.
func TestMethodsOffersAdmits(t *testing.T) {
	follow := flow.Methods{Open: []string{"sms"}}
	own := flow.Methods{Open: []string{"sms"}, Own: true}
	for _, c := range []struct {
		m              flow.Methods
		method         string
		offers, admits bool
	}{
		{follow, "sms", true, true},
		{follow, "password", false, true},
		{own, "sms", true, true},
		{own, "password", false, false},
	} {
		if c.m.Offers(c.method) != c.offers || c.m.Admits(c.method) != c.admits {
			t.Errorf("%+v %s: offers %v admits %v", c.m, c.method, c.m.Offers(c.method), c.m.Admits(c.method))
		}
	}
	if follow.None() || !(flow.Methods{Own: true}).None() {
		t.Error("none")
	}
}
