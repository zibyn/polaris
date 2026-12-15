package pow_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	altcha "github.com/altcha-org/altcha-lib-go/v2"

	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/pow"
)

func TestVerify(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	p, err := pow.New(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := p.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	solved := Solve(t, ch)

	for name, payload := range map[string]string{
		"missing":  "",
		"garbage":  "not base64 json",
		"unsolved": encode(t, altcha.Payload{Challenge: ch, Solution: altcha.Solution{Counter: -1, DerivedKey: "00"}}),
	} {
		if err := p.Verify(ctx, payload); !errors.Is(err, pow.ErrUnsolved) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A challenge signed with another secret is forged.
	counter := 1
	forged, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
		Algorithm: ch.Parameters.Algorithm, Cost: ch.Parameters.Cost, Counter: &counter,
		DeriveKey: altcha.DeriveKeyPBKDF2(), HMACSignatureSecret: "guessed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(ctx, Solve(t, forged)); !errors.Is(err, pow.ErrUnsolved) {
		t.Errorf("forged: %v", err)
	}

	if err := p.Verify(ctx, solved); err != nil {
		t.Fatalf("solved: %v", err)
	}
	if err := p.Verify(ctx, solved); !errors.Is(err, pow.ErrUnsolved) {
		t.Errorf("replayed: %v", err)
	}
}

// Solve does what the browser widget does.
func Solve(t *testing.T, ch altcha.Challenge) string {
	t.Helper()
	sol, err := altcha.SolveChallenge(altcha.SolveChallengeOptions{Challenge: ch, DeriveKey: altcha.DeriveKeyPBKDF2()})
	if err != nil || sol == nil {
		t.Fatalf("solve: %v", err)
	}
	return encode(t, altcha.Payload{Challenge: ch, Solution: *sol})
}

func encode(t *testing.T, p altcha.Payload) string {
	js, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(js)
}

// pow_secret is generated in Go, not by a column default (ADR 0030): a fresh
// instance has none until the service starts, the first start generates one,
// and every replica reads the same secret back.
func TestSecretGeneratedByGo(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE settings SET pow_secret = ''"); err != nil {
		t.Fatal(err)
	}
	p, err := pow.New(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := pool.QueryRow(ctx, "SELECT pow_secret FROM settings").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "" {
		t.Fatal("pow.New left pow_secret empty; it should generate and store one")
	}
	again, err := pow.New(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	var storedAgain string
	if err := pool.QueryRow(ctx, "SELECT pow_secret FROM settings").Scan(&storedAgain); err != nil {
		t.Fatal(err)
	}
	if storedAgain != stored {
		t.Fatalf("second start replaced the secret: %q -> %q", stored, storedAgain)
	}
	ch, err := p.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Verify(ctx, Solve(t, ch)); err != nil {
		t.Errorf("a challenge from one replica did not verify on another: %v", err)
	}
}
