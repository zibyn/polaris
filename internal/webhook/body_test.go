package webhook

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// Facts are the one Go definition of what a delivery keeps: the User event
// facts (type, sub, changed) or a logout's sub and sid.
func TestFactsSerialization(t *testing.T) {
	for _, c := range []struct {
		name string
		got  []byte
		want string
	}{
		{"user.updated", facts.UserUpdated("ALICE", "phone").Payload(), `{"type":"user.updated","sub":"ALICE","changed":["phone"]}`},
		{"user.updated several", facts.UserUpdated("ALICE", "phone", "email").Payload(), `{"type":"user.updated","sub":"ALICE","changed":["phone","email"]}`},
		{"user.updated template", facts.UserUpdated("", "roles").Payload(), `{"type":"user.updated","changed":["roles"]}`},
		{"user.disabled", facts.UserEvent("user.disabled", "ALICE").Payload(), `{"type":"user.disabled","sub":"ALICE"}`},
		{"user.enabled", facts.UserEvent("user.enabled", "ALICE").Payload(), `{"type":"user.enabled","sub":"ALICE"}`},
		{"user.deleted", facts.UserEvent("user.deleted", "ALICE").Payload(), `{"type":"user.deleted","sub":"ALICE"}`},
		{"logout", facts.Logout("ALICE", "s1").Payload(), `{"sub":"ALICE","sid":"s1"}`},
	} {
		if string(c.got) != c.want {
			t.Errorf("%s: %s, want %s", c.name, c.got, c.want)
		}
	}
	if facts.SubKey != "sub" {
		t.Errorf("SubKey = %q, want sub", facts.SubKey)
	}
}

// A delivery's facts become the documented payload (docs/spec/protocol.md#webhook):
// {"type", "timestamp", "data"}, the timestamp RFC 3339 in UTC, changed only
// on user.updated.
func TestEventBody(t *testing.T) {
	at := pgtype.Timestamptz{Time: time.Date(2026, 11, 5, 9, 2, 3, 456, time.FixedZone("CST", 8*3600)), Valid: true}
	for name, c := range map[string]struct {
		facts facts.Facts
		want  string
	}{
		"user.updated":  {facts.UserUpdated("ALICE", "phone"), `{"type":"user.updated","timestamp":"2026-11-05T01:02:03Z","data":{"sub":"ALICE","changed":["phone"]}}`},
		"user.disabled": {facts.UserEvent("user.disabled", "ALICE"), `{"type":"user.disabled","timestamp":"2026-11-05T01:02:03Z","data":{"sub":"ALICE"}}`},
		"user.enabled":  {facts.UserEvent("user.enabled", "ALICE"), `{"type":"user.enabled","timestamp":"2026-11-05T01:02:03Z","data":{"sub":"ALICE"}}`},
		"user.deleted":  {facts.UserEvent("user.deleted", "ALICE"), `{"type":"user.deleted","timestamp":"2026-11-05T01:02:03Z","data":{"sub":"ALICE"}}`},
	} {
		got, err := eventBody(sqlc.ClaimDeliveriesRow{Payload: c.facts.Payload(), CreatedAt: at})
		if err != nil || string(got) != c.want {
			t.Errorf("%s:\n got %s %v\nwant %s", name, got, err, c.want)
		}
	}
}
