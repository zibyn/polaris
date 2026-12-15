package login

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/channel"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/otp"
	"github.com/zibyn/polaris/internal/passkey"
	"github.com/zibyn/polaris/internal/pow"
	"github.com/zibyn/polaris/internal/profile"
	"github.com/zibyn/polaris/internal/provider"
	"github.com/zibyn/polaris/internal/twofactor"
)

// TestNextStep pins the order every login runs after the first factor:
// 待激活, 两步验证, 绑手机号, 同意协议. The transports only render the step; the
// order itself lives in nextStep.
func TestNextStep(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypt.NewKeyring(1, map[byte][]byte{1: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example"
	keys := oidcstore.NewKeys(pool, keyring)
	ids := identity.New(pool, keyring)
	tf := twofactor.New(pool, keyring)
	channels := channel.NewStore(pool, keyring)
	codes := otp.New(pool, channels)
	providers := provider.NewStore(pool, keyring, ids)
	passkeys, err := passkey.New(pool, issuer)
	if err != nil {
		t.Fatal(err)
	}
	work, err := pow.New(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, issuer, Deps{
		Pool: pool, Keys: keys, OIDC: oidcstore.New(pool, keyring), IDs: ids, TwoFactor: tf,
		Codes: codes, PoW: work, Providers: providers, Passkeys: passkeys, Profiles: profile.New(pool, issuer),
	})
	if err != nil {
		t.Fatal(err)
	}

	seq := 0
	unique := func(prefix string) string {
		seq++
		return fmt.Sprintf("%s%d@example.com", prefix, seq)
	}
	phone := func() string {
		seq++
		return fmt.Sprintf("+86138%08d", seq)
	}
	active := func(t *testing.T, kind, value string) string {
		t.Helper()
		sub, err := s.ids.SignIn(ctx, kind, value)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	pending := func(t *testing.T) string {
		t.Helper()
		sub, err := s.ids.CreatePendingUser(ctx, unique("pending"), "password1", audit.System)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	enableTOTP := func(t *testing.T, sub string) {
		t.Helper()
		secret, err := tf.Begin(ctx, sub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tf.Confirm(ctx, sub, totpAt(secret, -1)); err != nil {
			t.Fatal(err)
		}
	}
	requirePhone := func(t *testing.T) {
		t.Helper()
		if _, err := pool.Exec(ctx, "UPDATE settings SET require_phone = true"); err != nil {
			t.Fatal(err)
		}
	}
	terms := func(t *testing.T) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE settings SET terms_version = 'v1',
			terms_url = 'https://example.com/terms', privacy_url = 'https://example.com/privacy'`); err != nil {
			t.Fatal(err)
		}
	}
	consent := func(t *testing.T, sub string) {
		t.Helper()
		if _, err := pool.Exec(ctx, "INSERT INTO consents (user_id, version, client_id) VALUES ($1, 'v1', 'test')", sub); err != nil {
			t.Fatal(err)
		}
	}
	reset := func(t *testing.T) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE settings SET require_phone = false,
			terms_version = '', terms_url = '', privacy_url = ''`); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name     string
		setup    func(*testing.T) (sub string, amr []string)
		signedIn bool
		want     flow.Step
	}{
		{
			name: "nothing left",
			setup: func(t *testing.T) (string, []string) {
				return active(t, "phone", phone()), []string{"pwd"}
			},
			want: flow.StepDone,
		},
		{
			name: "待激活 before 两步验证 and the rest",
			setup: func(t *testing.T) (string, []string) {
				sub := pending(t)
				enableTOTP(t, sub)
				requirePhone(t)
				terms(t)
				return sub, []string{"pwd"}
			},
			want: flow.StepSetPassword,
		},
		{
			name: "两步验证 before 同意协议 and 绑手机号",
			setup: func(t *testing.T) (string, []string) {
				sub := active(t, "email", unique("mfa"))
				enableTOTP(t, sub)
				requirePhone(t)
				terms(t)
				return sub, []string{"pwd"}
			},
			want: flow.StepTwoFactor,
		},
		{
			name: "mfa in amr clears 两步验证",
			setup: func(t *testing.T) (string, []string) {
				sub := active(t, "email", unique("mfa-amr"))
				enableTOTP(t, sub)
				requirePhone(t)
				return sub, []string{"mfa"}
			},
			want: flow.StepPhone,
		},
		{
			name: "同意协议 before 绑手机号",
			setup: func(t *testing.T) (string, []string) {
				requirePhone(t)
				terms(t)
				return active(t, "email", unique("phone")), []string{"pwd"}
			},
			want: flow.StepConsent,
		},
		{
			name: "绑手机号 after 同意协议",
			setup: func(t *testing.T) (string, []string) {
				sub := active(t, "email", unique("consented"))
				consent(t, sub)
				requirePhone(t)
				terms(t)
				return sub, []string{"pwd"}
			},
			want: flow.StepPhone,
		},
		{
			name: "同意协议 alone",
			setup: func(t *testing.T) (string, []string) {
				terms(t)
				return active(t, "phone", phone()), []string{"pwd"}
			},
			want: flow.StepConsent,
		},
		{
			name: "already signed in skips 两步验证",
			setup: func(t *testing.T) (string, []string) {
				sub := active(t, "email", unique("signed-in"))
				enableTOTP(t, sub)
				return sub, []string{"pwd"}
			},
			signedIn: true,
			want:     flow.StepDone,
		},
		{
			name: "already signed in still binds a phone",
			setup: func(t *testing.T) (string, []string) {
				requirePhone(t)
				return active(t, "email", unique("signed-in-phone")), []string{"pwd"}
			},
			signedIn: true,
			want:     flow.StepPhone,
		},
		{
			name: "already signed in still agrees to the terms",
			setup: func(t *testing.T) (string, []string) {
				terms(t)
				return active(t, "phone", phone()), []string{"pwd"}
			},
			signedIn: true,
			want:     flow.StepConsent,
		},
	}

	names := map[flow.Step]string{
		flow.StepDone: "done", flow.StepSetPassword: "setPassword", flow.StepTwoFactor: "totp",
		flow.StepPhone: "phone", flow.StepConsent: "consent",
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			sub, amr := tc.setup(t)
			got, err := s.flow.NextStep(ctx, sub, amr, tc.signedIn)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("nextStep = %s, want %s", names[got], names[tc.want])
			}
		})
	}
}

// totpAt is what an authenticator shows for secret, steps 30-second steps
// from now (RFC 6238).
func totpAt(secret string, steps int64) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+steps)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[sum[19]&0xf:])&0x7fffffff)%1_000_000)
}
