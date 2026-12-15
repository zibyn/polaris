package db

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// hook is one expected webhook delivery to the Application "hooked".
type hook struct {
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
}

func updated(sub string, changed ...string) hook {
	c := make([]any, len(changed))
	for i, k := range changed {
		c[i] = k
	}
	return hook{"user.updated", map[string]any{"sub": sub, "changed": c}}
}

func bare(typ, sub string) hook { return hook{typ, map[string]any{"sub": sub}} }

// userEventCases are, for every query that queues a User event, a write that
// changes something (exactly the expected deliveries) and one that changes
// nothing (none) — ADR 0026. Plus two writes that must never queue.
var userEventCases = []struct {
	query, name string
	setup       string // SQL run first, in the same transaction
	run         func(context.Context, *sqlc.Queries) error
	want        []hook
}{
	{"BindIdentifier", "binds", "", func(ctx context.Context, q *sqlc.Queries) error {
		return q.BindIdentifier(ctx, sqlc.BindIdentifierParams{UserID: "ALICE", Kind: "phone", Value: "+8613800138000", SecondFactor: false, DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "phone").Payload()})
	}, []hook{updated("ALICE", "phone")}},
	// BindIdentifier has no "unchanged" form: binding a kind the User already
	// has is a unique violation, which rolls the whole write back.

	{"ReplaceIdentifier", "new value", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.ReplaceIdentifier(ctx, sqlc.ReplaceIdentifierParams{UserID: "ALICE", Kind: "email", Value: "alice@new.example", SecondFactor: false, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "email").Payload()})
		return err
	}, []hook{updated("ALICE", "email")}},
	{"ReplaceIdentifier", "same value", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.ReplaceIdentifier(ctx, sqlc.ReplaceIdentifierParams{UserID: "ALICE", Kind: "email", Value: "alice@example.com", SecondFactor: false, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "email").Payload()})
		return err
	}, nil},

	{"RemoveIdentifier", "held", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.RemoveIdentifier(ctx, sqlc.RemoveIdentifierParams{UserID: "ALICE", Kind: "email", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "email").Payload()})
		return err
	}, []hook{updated("ALICE", "email")}},
	{"RemoveIdentifier", "not held", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.RemoveIdentifier(ctx, sqlc.RemoveIdentifierParams{UserID: "ALICE", Kind: "phone", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "phone").Payload()})
		return err
	}, nil},

	{"SetProfile", "new nickname", "UPDATE users SET nickname = 'A' WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", SetNickname: true, Nickname: "B", Set: []byte("{}"), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{}})
		return err
	}, []hook{updated("ALICE", "profile")}},
	{"SetProfile", "same nickname", "UPDATE users SET nickname = 'A' WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", SetNickname: true, Nickname: "A", Set: []byte("{}"), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{}})
		return err
	}, nil},
	{"SetProfile", "clear when none", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", SetNickname: true, Nickname: "", Set: []byte("{}"), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{"name"}})
		return err
	}, nil},
	{"SetProfile", "nickname left alone", "UPDATE users SET nickname = 'A' WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", Nickname: "", Set: []byte("{}"), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{}})
		return err
	}, nil},
	{"SetProfile", "new claim", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", Set: []byte(`{"name":"Alice"}`), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{}})
		return err
	}, []hook{updated("ALICE", "profile")}},
	{"SetProfile", "same claim", `UPDATE users SET profile = '{"name":"Alice"}' WHERE id = 'ALICE'`, func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", Set: []byte(`{"name":"Alice"}`), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{}})
		return err
	}, nil},
	{"SetProfile", "claim cleared", `UPDATE users SET profile = '{"name":"Alice"}' WHERE id = 'ALICE'`, func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: "ALICE", Set: []byte("{}"), DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload(), Clear: []string{"name"}})
		return err
	}, []hook{updated("ALICE", "profile")}},

	{"SetAvatar", "new avatar", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetAvatar(ctx, sqlc.SetAvatarParams{UserID: "ALICE", Avatar: "k1", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload()})
		return err
	}, []hook{updated("ALICE", "profile")}},
	{"SetAvatar", "same avatar", "UPDATE users SET avatar = 'k1' WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetAvatar(ctx, sqlc.SetAvatarParams{UserID: "ALICE", Avatar: "k1", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "profile").Payload()})
		return err
	}, nil},

	{"SetUserRoles", "other Roles", "", func(ctx context.Context, q *sqlc.Queries) error {
		return q.SetUserRoles(ctx, sqlc.SetUserRolesParams{UserID: "ALICE", Api: "track", Roles: []string{"viewer", "editor"}, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "roles").Payload()})
	}, []hook{updated("ALICE", "roles")}},
	{"SetUserRoles", "fewer Roles", "", func(ctx context.Context, q *sqlc.Queries) error {
		return q.SetUserRoles(ctx, sqlc.SetUserRolesParams{UserID: "ALICE", Api: "track", Roles: []string{}, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "roles").Payload()})
	}, []hook{updated("ALICE", "roles")}},
	{"SetUserRoles", "same Roles", "", func(ctx context.Context, q *sqlc.Queries) error {
		return q.SetUserRoles(ctx, sqlc.SetUserRolesParams{UserID: "ALICE", Api: "track", Roles: []string{"viewer"}, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("ALICE", "roles").Payload()})
	}, nil},

	{"DeleteAPI", "held", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteAPI(ctx, sqlc.DeleteAPIParams{Identifier: "track", Force: true, DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("", "roles").Payload(), DeliverySubKey: facts.SubKey})
		return err
	}, []hook{updated("ALICE", "roles"), updated("BOB", "roles")}},
	{"DeleteAPI", "held by no one", "DELETE FROM user_roles WHERE api = 'track'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteAPI(ctx, sqlc.DeleteAPIParams{Identifier: "track", Force: true, DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("", "roles").Payload(), DeliverySubKey: facts.SubKey})
		return err
	}, nil},

	{"DeleteRole", "held", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteRole(ctx, sqlc.DeleteRoleParams{Api: "track", Key: "editor", Force: true, DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("", "roles").Payload(), DeliverySubKey: facts.SubKey})
		return err
	}, []hook{updated("BOB", "roles")}},
	{"DeleteRole", "held by no one", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteRole(ctx, sqlc.DeleteRoleParams{Api: "track", Key: "unused", Force: true, DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserUpdated("", "roles").Payload(), DeliverySubKey: facts.SubKey})
		return err
	}, nil},

	{"SetUserDisabled", "disable", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetUserDisabled(ctx, sqlc.SetUserDisabledParams{UserID: "ALICE", Disabled: true, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.disabled", "ALICE").Payload()})
		return err
	}, []hook{bare("user.disabled", "ALICE")}},
	{"SetUserDisabled", "enable", "UPDATE users SET disabled_at = now() WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetUserDisabled(ctx, sqlc.SetUserDisabledParams{UserID: "ALICE", Disabled: false, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.enabled", "ALICE").Payload()})
		return err
	}, []hook{bare("user.enabled", "ALICE")}},
	{"SetUserDisabled", "already enabled", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetUserDisabled(ctx, sqlc.SetUserDisabledParams{UserID: "ALICE", Disabled: false, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.enabled", "ALICE").Payload()})
		return err
	}, nil},
	{"SetUserDisabled", "already disabled", "UPDATE users SET disabled_at = now() WHERE id = 'ALICE'", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.SetUserDisabled(ctx, sqlc.SetUserDisabledParams{UserID: "ALICE", Disabled: true, ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.disabled", "ALICE").Payload()})
		return err
	}, nil},

	{"DeleteUser", "exists", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteUser(ctx, sqlc.DeleteUserParams{UserID: "ALICE", ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.deleted", "ALICE").Payload()})
		return err
	}, []hook{bare("user.deleted", "ALICE")}},
	{"DeleteUser", "no such User", "", func(ctx context.Context, q *sqlc.Queries) error {
		_, err := q.DeleteUser(ctx, sqlc.DeleteUserParams{UserID: "NOBODY", ByID: "OWNER", ByType: "user", DeliveryID: "d", DeliveryKind: "webhook", DeliveryAttempts: 0, DeliveryPayload: facts.UserEvent("user.deleted", "NOBODY").Payload()})
		return err
	}, nil},

	// Sign-up: a new User, with the default Roles and an Identifier, is not
	// an update of anyone.
	{"CreateUser", "with a default Role", "UPDATE roles SET default_role = true WHERE api = 'track' AND key = 'viewer'", func(ctx context.Context, q *sqlc.Queries) error {
		return q.CreateUser(ctx, sqlc.CreateUserParams{ID: "CAROL", Status: "active"})
	}, nil},
	{"AddIdentifier", "on sign-up", "INSERT INTO users (id, status) VALUES ('CAROL', 'active')", func(ctx context.Context, q *sqlc.Queries) error {
		return q.AddIdentifier(ctx, sqlc.AddIdentifierParams{UserID: "CAROL", Kind: "email", Value: "carol@example.com", SecondFactor: false})
	}, nil},
}

// Each case runs in its own rolled-back transaction over the same world:
// Applications "hooked" (with a webhook) and "plain"; ALICE with an email
// and Role viewer on API track; BOB with Role editor.
func TestUserEventQueries(t *testing.T) {
	pool := dbtest.Fresh(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO applications (client_id, name, type, builtin, refresh_tokens, require_role, token_auth_method, jwks, webhook_url, webhook_secret) VALUES
			('hooked', 'hooked', 'public', false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, 'https://rp.example/hook', 'x'),
			('plain', 'plain', 'public', false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, NULL, NULL);
		INSERT INTO apis (identifier, name, builtin) VALUES ('track', 'Track', false);
		INSERT INTO roles (api, key, name, builtin, default_role) VALUES ('track', 'viewer', 'V', false, false), ('track', 'editor', 'E', false, false), ('track', 'unused', 'U', false, false);
		INSERT INTO users (id, status) VALUES ('ALICE', 'active'), ('BOB', 'active');
		INSERT INTO identifiers (user_id, kind, value, second_factor) VALUES ('ALICE', 'email', 'alice@example.com', false);
		INSERT INTO user_roles (user_id, api, role) VALUES ('ALICE', 'track', 'viewer'), ('BOB', 'track', 'editor');
	`); err != nil {
		t.Fatal(err)
	}

	for _, c := range userEventCases {
		t.Run(c.query+"/"+c.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck
			if c.setup != "" {
				if _, err := tx.Exec(ctx, c.setup); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.run(ctx, sqlc.New(tx)); err != nil {
				t.Fatal(err)
			}
			got := queued(t, tx)
			if len(got) != len(c.want) {
				t.Fatalf("queued %+v, want %+v", got, c.want)
			}
			for i, g := range got {
				gj, _ := json.Marshal(g)
				wj, _ := json.Marshal(c.want[i])
				if string(gj) != string(wj) {
					t.Errorf("delivery %d: %s, want %s", i, gj, wj)
				}
			}
		})
	}
}

// queued reads the webhook deliveries in tx, ordered by sub, checking each
// goes to "hooked" with a timestamp, and returns them without it.
func queued(t *testing.T, tx pgx.Tx) []hook {
	t.Helper()
	rows, err := tx.Query(context.Background(), `
		SELECT client_id, payload, created_at FROM webhook_deliveries WHERE kind = 'webhook' ORDER BY payload->>'sub'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []hook
	for rows.Next() {
		var to string
		var p map[string]any
		var at pgtype.Timestamptz
		if err := rows.Scan(&to, &p, &at); err != nil {
			t.Fatal(err)
		}
		if to != "hooked" || !at.Valid {
			t.Errorf("delivery to %s at %v: %v", to, at, p)
		}
		h := hook{Type: p["type"].(string), Data: map[string]any{}}
		for k, v := range p {
			if k != "type" {
				h.Data[k] = v
			}
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every query that queues a User event (an INSERT INTO webhook_deliveries
// other than the shared logout enqueue) must be in userEventCases with a
// write that queues something, so a new one cannot go untested.
func TestUserEventQueriesAllListed(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("no queries", err)
	}
	var calling []string
	name := regexp.MustCompile(`(?m)^-- name: (\w+)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		ms := name.FindAllStringSubmatchIndex(src, -1)
		for i, m := range ms {
			end := len(src)
			if i+1 < len(ms) {
				end = ms[i+1][0]
			}
			block := src[m[0]:end]
			if strings.Contains(block, "INSERT INTO webhook_deliveries") && !strings.Contains(block, "backchannel_logout_uri") {
				calling = append(calling, src[m[2]:m[3]])
			}
		}
	}
	var listed []string
	for _, c := range userEventCases {
		if len(c.want) > 0 && !slices.Contains(listed, c.query) {
			listed = append(listed, c.query)
		}
	}
	slices.Sort(calling)
	slices.Sort(listed)
	if !slices.Equal(calling, listed) {
		t.Errorf("queries queueing a User event: %v; listed with an event: %v", calling, listed)
	}
}

// Webhook event and logout fact shapes are serialized in Go: every query
// that queues a delivery only fans it out per Application from the payload
// parameter, and the one shared logout enqueue is the only logout insert.
func TestWebhookFactsSerializedOnlyInGo(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("no queries", err)
	}
	name := regexp.MustCompile(`(?m)^-- name: (\w+)`)
	var userEvents, logouts []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		ms := name.FindAllStringSubmatchIndex(src, -1)
		for i, m := range ms {
			end := len(src)
			if i+1 < len(ms) {
				end = ms[i+1][0]
			}
			block := src[m[0]:end]
			if !strings.Contains(block, "INSERT INTO webhook_deliveries") {
				continue
			}
			qname := src[m[2]:m[3]]
			for _, shape := range []string{"jsonb_build_object('type'", "jsonb_build_object('sub'", "jsonb_build_object('sid'", "jsonb_build_object('changed'"} {
				if strings.Contains(block, shape) {
					t.Errorf("%s builds webhook facts in SQL (%s)", qname, shape)
				}
			}
			if strings.Contains(block, "backchannel_logout_uri") {
				logouts = append(logouts, qname)
				if !strings.Contains(block, "@delivery_payloads") {
					t.Errorf("%s queues logout without Go-serialized payloads", qname)
				}
			} else {
				userEvents = append(userEvents, qname)
				if !strings.Contains(block, "@delivery_payload") && !strings.Contains(block, "@delivery_sub_key") {
					t.Errorf("%s queues a user event without a Go-serialized payload", qname)
				}
			}
		}
	}
	if !slices.Equal(logouts, []string{"EndSessions"}) {
		t.Errorf("logout enqueue queries = %v, want the one shared EndSessions", logouts)
	}
	if len(userEvents) != 10 {
		t.Errorf("user event enqueue queries = %v, want 10", userEvents)
	}
}

// Logout facts are serialized in Go too: the shared ending statement fans
// the caller's payload out to the Applications with a logout URI.
func TestLogoutFactsQueued(t *testing.T) {
	pool := dbtest.Fresh(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO applications (client_id, name, type, secret_hash, builtin, refresh_tokens, require_role, token_auth_method, jwks, backchannel_logout_uri) VALUES
			('rp', 'rp', 'confidential', '\x00', false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, 'https://rp.example/logout'),
			('plain', 'plain', 'public', NULL, false, true, false, 'client_secret_basic', '{"keys": []}'::jsonb, NULL);
		INSERT INTO users (id, status) VALUES ('ALICE', 'active');
		INSERT INTO sessions (id, user_id, auth_time, amr, lapses_at, idle_timeout, max_lifetime) VALUES
			('s1', 'ALICE', now(), '{pwd}', now() + interval '30 days', '30 days', '90 days');
		INSERT INTO session_applications (session_id, client_id) VALUES ('s1', 'rp');`); err != nil {
		t.Fatal(err)
	}
	payloads, err := json.Marshal(map[string]facts.Facts{"s1": facts.Logout("ALICE", "s1")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlc.New(pool).EndSessions(ctx, sqlc.EndSessionsParams{
		Now: pgtype.Timestamptz{Time: time.Now(), Valid: true}, Ids: []string{"s1"}, LiveIds: []string{"s1"},
		DeliveryPayloads: payloads, DeliveryID: "d", DeliverySep: ":", DeliveryKind: "logout",
		DeliveryAttempts: 0, DirectClients: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	var clientID string
	var payload map[string]any
	if err := pool.QueryRow(ctx, "SELECT client_id, payload FROM webhook_deliveries").Scan(&clientID, &payload); err != nil {
		t.Fatal(err)
	}
	if clientID != "rp" || payload["sub"] != "ALICE" || payload["sid"] != "s1" || len(payload) != 2 {
		t.Errorf("logout delivery to %s: %v", clientID, payload)
	}
}
