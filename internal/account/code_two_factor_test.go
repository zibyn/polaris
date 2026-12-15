package account_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/zibyn/polaris/internal/identity"
)

// codeFactors is whether me says the User added the 短信 and 邮箱 second
// factors.
func (e *env) codeFactors(tok string) (sms, email bool) {
	e.t.Helper()
	got := e.twoFactorFacts(tok)
	return got.Factors["sms"].Added, got.Factors["email"].Added
}

// A User with a phone number and another way in adds it as a second factor
// and turns 两步验证 on with it alone, getting the 10 recovery codes; adding
// and removing the email after keeps them. The last factor cannot go (ADR
// 0038).
func TestCodeSecondFactors(t *testing.T) {
	e := start(t)
	e.user("ALICE", "phone:+8613800138000", "email:alice@example.com")
	tok := e.signIn("ALICE", 0)

	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 422 {
		t.Errorf("turn on with no factor: %d", c)
	}
	if c := e.call("PUT", e.signIn("ALICE", time.Hour), "/v1/account/2fa/identifiers/phone", nil, nil); c != 403 {
		t.Errorf("add without reauthentication: %d", c)
	}
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS: %d", c)
	}
	if sms, email := e.codeFactors(tok); !sms || email {
		t.Errorf("me after adding SMS: %v %v", sms, email)
	}
	var codes recoveryCodes
	if c := e.call("POST", tok, "/v1/account/2fa", nil, &codes); c != 200 {
		t.Fatalf("turn on with SMS: %d", c)
	}
	checkRecoveryCodes(t, codes.RecoveryCodes)
	e.audited(t, "sms.added", 1)
	e.audited(t, "mfa.enabled", 1)

	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 204 {
		t.Fatalf("add email: %d", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("remove SMS: %d", c)
	}
	if got := e.twoFactorOf(tok); !got.Enabled || got.RecoveryCodesLeft != 10 {
		t.Errorf("after adding and removing: %+v", got)
	}
	e.audited(t, "email.added", 1)
	e.audited(t, "sms.removed", 1)
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 404 {
		t.Errorf("remove SMS again: %d, want 404", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 409 {
		t.Errorf("remove the last factor: %d, want 409", c)
	}
	if sms, email := e.codeFactors(tok); sms || !email {
		t.Errorf("me at the end: %v %v", sms, email)
	}
}

// A phone number that is the User's only way in protects nothing as a
// second factor: every login by it would leave the recovery codes alone.
func TestOnlyWayInIsNoSecondFactor(t *testing.T) {
	e := start(t)
	e.user("ALICE", "phone:+8613800138000")
	tok := e.signIn("ALICE", 0)
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 422 {
		t.Errorf("add the only way in: %d, want 422", c)
	}
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 422 {
		t.Errorf("add an email not bound: %d, want 422", c)
	}
	e.password("ALICE", "password1")
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Errorf("add with a password too: %d", c)
	}
}

// With Passkey login off a Passkey is no factor at all: deleting one leaves
// what 两步验证 can be passed with as it was, so it is not refused.
func TestPasskeysDoNotCountWhilePasskeyLoginIsOff(t *testing.T) {
	e := start(t)
	e.user("ALICE", "phone:+8613800138000")
	tok := e.signIn("ALICE", 0)
	first := e.passkey("ALICE", "手机")
	e.passkey("ALICE", "电脑")
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		t.Fatalf("turn on with Passkeys: %d", c)
	}
	e.setPasskeyLogin(false)
	if c := e.call("DELETE", tok, "/v1/account/passkeys/"+first, nil, nil); c != 204 {
		t.Errorf("delete one of two Passkeys, Passkey login off: %d, want 204", c)
	}
}

// With the SMS Channel gone, the phone number is no factor 两步验证 can be
// passed with: removing it, as a factor or by unbinding it, leaves that as it
// was, so neither is refused though it was all 两步验证 had.
func TestRemovingAnUnusableFactor(t *testing.T) {
	e := start(t)
	e.user("ALICE", "phone:+8613800138000", "email:alice@example.com")
	tok := e.signIn("ALICE", 0)
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		t.Fatalf("turn on with SMS: %d", c)
	}
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM channels WHERE kind = 'phone'"); err != nil {
		t.Fatal(err)
	}
	// me says so, for the account center not to hold the removal back.
	got := e.twoFactorFacts(tok)
	if f := got.Factors["sms"]; f != (factorFact{Added: true, Removable: true}) {
		t.Errorf("me with the phone Channel gone: SMS %+v", f)
	}
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Errorf("remove SMS, its Channel gone: %d, want 204", c)
	}
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS again: %d", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/identifiers/phone", nil, nil); c != 204 {
		t.Errorf("unbind the phone number, its Channel gone: %d, want 204", c)
	}
	e.audited(t, "sms.removed", 2)
}

// smsOnly is ALICE with 两步验证 on by her phone number alone, in a Session
// in need of reauthentication.
func (e *env) smsOnly() string {
	e.t.Helper()
	e.user("ALICE", "phone:+8613800138000")
	e.password("ALICE", "password1")
	tok := e.signIn("ALICE", 0)
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		e.t.Fatalf("add SMS: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		e.t.Fatalf("turn on with SMS: %d", c)
	}
	if _, err := e.pool.Exec(context.Background(), "UPDATE sessions SET auth_time = now() - interval '1 hour'"); err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// With 两步验证 on by SMS alone, a code to the phone number reauthenticates
// as sms + mfa; the email, not added, sends nothing (ADR 0038).
func TestReauthenticationWithSMSFactor(t *testing.T) {
	e := start(t)
	tok := e.smsOnly()
	if _, err := e.pool.Exec(context.Background(), "INSERT INTO identifiers (user_id, kind, value, second_factor) VALUES ('ALICE', 'email', 'alice@example.com', false)"); err != nil {
		t.Fatal(err)
	}

	if c := e.call("POST", tok, "/v1/account/reauth/code", map[string]string{"kind": "email"}, nil); c != 422 {
		t.Errorf("send to the email, not a factor: %d, want 422", c)
	}
	if c := e.call("POST", tok, "/v1/account/reauth/code", map[string]string{"kind": "phone"}, nil); c != 204 {
		t.Fatalf("send to the phone: %d", c)
	}
	code := e.inbox.take("+8613800138000")
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "phone", "code": "000000"}, nil); c != 422 {
		t.Errorf("wrong code: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "email", "code": code}, nil); c != 422 {
		t.Errorf("the code, by the email: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "phone", "code": code}, nil); c != 204 {
		t.Fatalf("reauth by SMS: %d", c)
	}
	var amr []string
	if err := e.pool.QueryRow(context.Background(), "SELECT amr FROM sessions").Scan(&amr); err != nil ||
		!slices.Equal(amr, []string{"sms", "mfa"}) {
		t.Errorf("amr %v: %v", amr, err)
	}
	if got := e.logins("login.failed"); !slices.Equal(got, []string{"code"}) {
		t.Errorf("login.failed: %v", got)
	}
}

// Wrong codes at reauthentication count toward 2fa:<sub>: the tenth locks
// 两步验证, and the second step of a login, from anywhere, is refused too.
func TestReauthenticationSMSFactorLock(t *testing.T) {
	e := start(t)
	tok := e.smsOnly()
	for i := range 10 {
		if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "phone", "code": "000000"}, nil); c != 422 {
			t.Fatalf("wrong code %d: %d", i+1, c)
		}
	}
	err := identity.New(e.pool, e.keyring).SecondFactor(context.Background(),
		identity.Attempt{ClientID: "app", IP: "198.51.100.7"}, "ALICE", "totp", func() error { return nil })
	if !errors.Is(err, identity.ErrTwoFactorLocked) {
		t.Errorf("login second step after the lock: %v", err)
	}
}

// Unbinding the phone number that is 两步验证's last factor is refused; with
// another factor left it goes, and the factor with it (ADR 0038).
func TestUnbindCodeSecondFactor(t *testing.T) {
	e := start(t)
	e.user("ALICE", "phone:+8613800138000", "email:alice@example.com")
	tok := e.signIn("ALICE", 0)
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		t.Fatalf("turn on with SMS: %d", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/identifiers/phone", nil, nil); c != 409 {
		t.Errorf("unbind the last factor's phone number: %d, want 409", c)
	}
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 204 {
		t.Fatalf("add email: %d", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("unbind the phone number with the email left: %d", c)
	}
	e.audited(t, "sms.removed", 1)
	if sms, email := e.codeFactors(tok); sms || !email {
		t.Errorf("me after unbinding: %v %v", sms, email)
	}
}

// emailOnly is ALICE with 两步验证 on by her email alone, in a Session in
// need of reauthentication.
func (e *env) emailOnly() string {
	e.t.Helper()
	e.user("ALICE", "email:alice@example.com")
	e.password("ALICE", "password1")
	tok := e.signIn("ALICE", 0)
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 204 {
		e.t.Fatalf("add email: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		e.t.Fatalf("turn on with email: %d", c)
	}
	if _, err := e.pool.Exec(context.Background(), "UPDATE sessions SET auth_time = now() - interval '1 hour'"); err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// With 两步验证 on by email alone, a code to the email reauthenticates as
// otp + mfa; the phone, not added, sends nothing.
func TestReauthenticationWithEmailFactor(t *testing.T) {
	e := start(t)
	tok := e.emailOnly()
	if _, err := e.pool.Exec(context.Background(), "INSERT INTO identifiers (user_id, kind, value, second_factor) VALUES ('ALICE', 'phone', '+8613800138000', false)"); err != nil {
		t.Fatal(err)
	}
	if c := e.call("POST", tok, "/v1/account/reauth/code", map[string]string{"kind": "phone"}, nil); c != 422 {
		t.Errorf("send to the phone, not a factor: %d, want 422", c)
	}
	if c := e.call("POST", tok, "/v1/account/reauth/code", map[string]string{"kind": "email"}, nil); c != 204 {
		t.Fatalf("send to the email: %d", c)
	}
	code := e.inbox.take("alice@example.com")
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "email", "code": "000000"}, nil); c != 422 {
		t.Errorf("wrong code: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "email", "code": code}, nil); c != 204 {
		t.Fatalf("reauth by email: %d", c)
	}
	var amr []string
	if err := e.pool.QueryRow(context.Background(), "SELECT amr FROM sessions").Scan(&amr); err != nil ||
		!slices.Equal(amr, []string{"otp", "mfa"}) {
		t.Errorf("amr %v: %v", amr, err)
	}
	if got := e.logins("login.failed"); !slices.Equal(got, []string{"code"}) {
		t.Errorf("login.failed: %v", got)
	}
}

// Wrong email codes at reauthentication count toward 2fa:<sub>: the tenth
// locks 两步验证, and a right code is refused too.
func TestReauthenticationEmailFactorLock(t *testing.T) {
	e := start(t)
	tok := e.emailOnly()
	for i := range 10 {
		if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "email", "code": "000000"}, nil); c != 422 {
			t.Fatalf("wrong code %d: %d", i+1, c)
		}
	}
	if c := e.call("POST", tok, "/v1/account/reauth/code", map[string]string{"kind": "email"}, nil); c != 204 {
		t.Fatalf("send to the email: %d", c)
	}
	code := e.inbox.take("alice@example.com")
	if c := e.call("POST", tok, "/v1/account/reauth", map[string]string{"kind": "email", "code": code}, nil); c != 422 {
		t.Errorf("right code while locked: %d, want 422", c)
	}
	var n int
	if err := e.pool.QueryRow(context.Background(),
		"SELECT count(*) FROM audit_log WHERE sub = 'ALICE' AND event = 'login.two_factor_locked'").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d login.two_factor_locked events: %v", n, err)
	}
}

// factorFact is one second-factor entry of /v1/account/me as the server
// evaluates it.
type factorFact struct {
	Added     bool   `json:"added"`
	Usable    bool   `json:"usable"`
	Removable bool   `json:"removable"`
	Blocked   string `json:"blocked"`
}

type twoFactorFacts struct {
	Enabled           bool                  `json:"enabled"`
	RecoveryCodesLeft int                   `json:"recoveryCodesLeft"`
	Factors           map[string]factorFact `json:"factors"`
}

func (e *env) twoFactorFacts(tok string) twoFactorFacts {
	e.t.Helper()
	var got struct {
		TwoFactor twoFactorFacts `json:"twoFactor"`
	}
	if c := e.call("GET", tok, "/v1/account/me", nil, &got); c != 200 {
		e.t.Fatalf("me: %d", c)
	}
	return got.TwoFactor
}

// /v1/account/me returns the server-evaluated facts for every factor:
// added, usable, removable, and the 409 reason when removal is refused. The
// account center renders them instead of deriving its own.
func TestMeTwoFactorFacts(t *testing.T) {
	const lastFactor = "这是你唯一的两步验证方式,请先添加其他方式或关闭两步验证"
	e := start(t)
	e.user("ALICE", "phone:+8613800138000", "email:alice@example.com")
	tok := e.signIn("ALICE", 0)

	got := e.twoFactorFacts(tok)
	for _, k := range []string{"totp", "passkey", "sms", "email"} {
		if f := got.Factors[k]; f.Added || f.Usable || f.Removable || f.Blocked != "" {
			t.Errorf("no factors, %s: %+v", k, f)
		}
	}

	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		t.Fatalf("turn on with SMS: %d", c)
	}
	got = e.twoFactorFacts(tok)
	if !got.Enabled || got.Factors["sms"] != (factorFact{Added: true, Usable: true, Blocked: lastFactor}) {
		t.Errorf("two-factor on by SMS alone: %+v", got)
	}
	if got.Factors["email"] != (factorFact{}) {
		t.Errorf("email not added: %+v", got.Factors["email"])
	}

	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 204 {
		t.Fatalf("add email: %d", c)
	}
	got = e.twoFactorFacts(tok)
	if f := got.Factors["sms"]; f != (factorFact{Added: true, Usable: true, Removable: true}) {
		t.Errorf("SMS with email also present: %+v", f)
	}
	if f := got.Factors["email"]; f != (factorFact{Added: true, Usable: true, Removable: true}) {
		t.Errorf("email with SMS also present: %+v", f)
	}

	// Two Passkeys: deleting one is allowed; the last one is 两步验证's last
	// factor only once the SMS and email factors are gone (they are not).
	e.passkey("ALICE", "手机")
	e.passkey("ALICE", "电脑")
	got = e.twoFactorFacts(tok)
	if f := got.Factors["passkey"]; f != (factorFact{Added: true, Usable: true, Removable: true}) {
		t.Errorf("two Passkeys: %+v", f)
	}
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("remove SMS: %d", c)
	}
	if c := e.call("DELETE", tok, "/v1/account/2fa/identifiers/email", nil, nil); c != 204 {
		t.Fatalf("remove email: %d", c)
	}
	if code, list := e.passkeys(tok); code != 200 || len(list) != 2 {
		t.Fatalf("passkeys: %d %+v", code, list)
	}
}

// With Passkey login off, a Passkey is added but not usable, so deleting it
// changes nothing and is allowed, while 两步验证 on by SMS alone blocks SMS.
func TestMeTwoFactorFactsUnusableFactors(t *testing.T) {
	const lastFactor = "这是你唯一的两步验证方式,请先添加其他方式或关闭两步验证"
	e := start(t)
	e.user("ALICE", "phone:+8613800138000", "email:alice@example.com")
	tok := e.signIn("ALICE", 0)
	e.passkey("ALICE", "手机")
	if c := e.call("PUT", tok, "/v1/account/2fa/identifiers/phone", nil, nil); c != 204 {
		t.Fatalf("add SMS: %d", c)
	}
	if c := e.call("POST", tok, "/v1/account/2fa", nil, nil); c != 200 {
		t.Fatalf("turn on: %d", c)
	}
	e.setPasskeyLogin(false)
	got := e.twoFactorFacts(tok)
	if f := got.Factors["passkey"]; f != (factorFact{Added: true, Removable: true}) {
		t.Errorf("Passkey with login off: %+v", f)
	}
	if f := got.Factors["sms"]; f != (factorFact{Added: true, Usable: true, Blocked: lastFactor}) {
		t.Errorf("SMS alone: %+v", f)
	}
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM channels WHERE kind = 'phone'"); err != nil {
		t.Fatal(err)
	}
	got = e.twoFactorFacts(tok)
	if f := got.Factors["sms"]; f != (factorFact{Added: true, Removable: true}) {
		t.Errorf("SMS with channel gone: %+v", f)
	}
}

// The removal guard matrix: TOTP, Passkey, SMS and email factors, each with
// the phone and email Channels configured or not and Passkey login on or
// off, added together while 两步验证 is on. Removing a factor is refused
// (409) only when it is usable and the only usable factor left; otherwise
// it is allowed (204).
func TestFactorRemovalMatrix(t *testing.T) {
	e := start(t)
	targets := []string{"totp", "passkey", "sms", "email"}
	caseNo := 0
	for _, target := range targets {
		for _, phoneChannel := range []bool{false, true} {
			for _, emailChannel := range []bool{false, true} {
				for _, passkeyLogin := range []bool{false, true} {
					name := fmt.Sprintf("%s/phone=%v/email=%v/passkeyLogin=%v", target, phoneChannel, emailChannel, passkeyLogin)
					t.Run(name, func(t *testing.T) {
						caseNo++
						sub := fmt.Sprintf("U%s%d%d%d", target, b2i(phoneChannel), b2i(emailChannel), b2i(passkeyLogin))
						phone := fmt.Sprintf("+8613%09d", caseNo)
						email := sub + "@example.com"
						e.user(sub, "phone:"+phone, "email:"+email)
						e.passkey(sub, "Passkey")
						ctx := context.Background()
						if _, err := e.pool.Exec(ctx, `UPDATE identifiers SET second_factor = true WHERE user_id = $1 AND kind IN ('phone', 'email')`, sub); err != nil {
							t.Fatal(err)
						}
						if _, err := e.pool.Exec(ctx, `INSERT INTO totp_credentials (user_id, secret, confirmed_at, last_step) VALUES ($1, '\x01', now(), 0)`, sub); err != nil {
							t.Fatal(err)
						}
						if _, err := e.pool.Exec(ctx, `INSERT INTO two_factor (user_id) VALUES ($1)`, sub); err != nil {
							t.Fatal(err)
						}
						if _, err := e.pool.Exec(ctx, `DELETE FROM channels WHERE kind IN ('phone', 'email')`); err != nil {
							t.Fatal(err)
						}
						for kind, on := range map[string]bool{"phone": phoneChannel, "email": emailChannel} {
							if on {
								if _, err := e.pool.Exec(ctx, `INSERT INTO channels (kind, plugin, config, version) VALUES ($1, 'webhook', '{}', 1)`, kind); err != nil {
									t.Fatal(err)
								}
							}
						}
						if _, err := e.pool.Exec(ctx, `UPDATE settings SET passkey_login = $1`, passkeyLogin); err != nil {
							t.Fatal(err)
						}
						tok := e.signIn(sub, 0)
						var passkeyID string
						if err := e.pool.QueryRow(ctx, `SELECT id FROM passkeys WHERE user_id = $1`, sub).Scan(&passkeyID); err != nil {
							t.Fatal(err)
						}
						usable := map[string]bool{
							"totp": true, "passkey": passkeyLogin,
							"sms": phoneChannel, "email": emailChannel,
						}
						count := 0
						for _, on := range usable {
							if on {
								count++
							}
						}
						want := 204
						if usable[target] && count == 1 {
							want = 409
						}
						method, path := "DELETE", ""
						switch target {
						case "totp":
							path = "/v1/account/2fa/totp"
						case "passkey":
							path = "/v1/account/passkeys/" + passkeyID
						case "sms":
							path = "/v1/account/2fa/identifiers/phone"
						case "email":
							path = "/v1/account/2fa/identifiers/email"
						}
						if got := e.call(method, tok, path, nil, nil); got != want {
							t.Errorf("%s: %d, want %d", name, got, want)
						}
					})
				}
			}
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
