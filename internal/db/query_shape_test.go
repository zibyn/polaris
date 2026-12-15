package db_test

import (
	"context"
	"slices"
	"testing"

	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// 待激活 is one predicate across queries: status pending and not disabled;
// disabled always wins. Every query that asks it gives the same answer.
func TestPendingPredicate(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	q := sqlc.New(pool)
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, status, disabled_at) VALUES
			('ACTIVE', 'active', NULL),
			('PENDING', 'pending', NULL),
			('DISABLED_PENDING', 'pending', now());
		INSERT INTO sessions (id, user_id, auth_time, amr, lapses_at, idle_timeout, max_lifetime) VALUES
			('s-pending', 'PENDING', now(), '{pwd}', now() + interval '30 days', '30 days', '90 days'),
			('s-disabled', 'DISABLED_PENDING', now(), '{pwd}', now() + interval '30 days', '30 days', '90 days')`); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		sub  string
		want bool
	}{
		{"PENDING", true},
		{"DISABLED_PENDING", false},
		{"ACTIVE", false},
	} {
		got, err := q.UserPending(ctx, tc.sub)
		if err != nil || got != tc.want {
			t.Errorf("UserPending(%s) = %v, %v; want %v", tc.sub, got, err, tc.want)
		}
		row, err := q.GetUser(ctx, tc.sub)
		if err != nil || row.Pending != tc.want {
			t.Errorf("GetUser(%s).Pending = %v, %v; want %v", tc.sub, row.Pending, err, tc.want)
		}
	}
	row, err := q.AccountSession(ctx, sqlc.AccountSessionParams{ID: "s-pending", UserID: "PENDING"})
	if err != nil || !row.Pending {
		t.Errorf("AccountSession(pending) pending = %v, %v; want true", row.Pending, err)
	}
	row, err = q.AccountSession(ctx, sqlc.AccountSessionParams{ID: "s-disabled", UserID: "DISABLED_PENDING"})
	if err != nil || row.Pending {
		t.Errorf("AccountSession(disabled pending) pending = %v, %v; want false", row.Pending, err)
	}

	ids := func(rows []sqlc.ListUsersRow) []string {
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}
	for _, tc := range []struct {
		status string
		want   []string
	}{
		{"pending", []string{"PENDING"}},
		{"active", []string{"ACTIVE", "DISABLED_PENDING"}},
		{"any", []string{"ACTIVE", "DISABLED_PENDING", "PENDING"}},
	} {
		rows, err := q.ListUsers(ctx, sqlc.ListUsersParams{Status: tc.status, Lim: 10})
		if err != nil {
			t.Fatal(err)
		}
		got := ids(rows)
		if !slices.Equal(got, tc.want) {
			t.Errorf("ListUsers(%s) = %v, want %v", tc.status, got, tc.want)
		}
	}

}

// Webhook fan-out needs one unique id per delivery even though Go passes a
// single generated base for the statement (ADR 0030: ids come from Go).
func TestWebhookFanOutIDs(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO applications (client_id, name, type, builtin, refresh_tokens, require_role, token_auth_method, jwks, webhook_url, webhook_secret) VALUES
			('one', 'one', 'public', false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, 'https://one.example/hook', 'x'),
			('two', 'two', 'public', false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, 'https://two.example/hook', 'x');
		INSERT INTO users (id, status) VALUES ('ALICE', 'active')`); err != nil {
		t.Fatal(err)
	}
	q := sqlc.New(pool)
	if err := q.BindIdentifier(ctx, sqlc.BindIdentifierParams{
		UserID: "ALICE", Kind: "email", Value: "alice@example.com", SecondFactor: false,
		DeliveryID: "go-generated", DeliveryKind: "webhook", DeliveryAttempts: 0,
		DeliveryPayload: facts.UserUpdated("ALICE", "email").Payload(),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, "SELECT id FROM webhook_deliveries ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if len(got) != 2 || got[0] == "" || got[1] == "" || got[0] == got[1] {
		t.Errorf("fan-out delivery ids = %q, want two distinct non-empty ids", got)
	}
}
