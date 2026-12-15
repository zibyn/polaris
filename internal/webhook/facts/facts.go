// Package facts defines the JSON a webhook delivery keeps in
// webhook_deliveries.payload: the facts of a User event, or a logout's sub
// and sid. The sender reads the same type; SQL only stores and fans it out.
package facts

import "encoding/json"

// SubKey is the payload key that holds the User's sub. Queries that fan an
// event out to several Users fill this key from the affected row.
const SubKey = "sub"

// Facts is the payload kept for a delivery: User event facts (type, sub,
// changed) or a logout's sub and sid.
type Facts struct {
	Type    string   `json:"type,omitempty"`
	Sub     string   `json:"sub,omitempty"`
	Changed []string `json:"changed,omitempty"`
	Sid     string   `json:"sid,omitempty"`
}

// UserUpdated is user.updated for sub, with what changed.
func UserUpdated(sub string, changed ...string) Facts {
	return Facts{Type: "user.updated", Sub: sub, Changed: changed}
}

// UserEvent is a User event that carries only its type and sub.
func UserEvent(typ, sub string) Facts {
	return Facts{Type: typ, Sub: sub}
}

// Logout is the Back-Channel Logout fact: the User and the Session.
func Logout(sub, sid string) Facts {
	return Facts{Sub: sub, Sid: sid}
}

// Payload serializes f as webhook_deliveries.payload stores it.
func (f Facts) Payload() []byte {
	b, _ := json.Marshal(f)
	return b
}

// Parse reads a stored payload.
func Parse(b []byte) (Facts, error) {
	var f Facts
	err := json.Unmarshal(b, &f)
	return f, err
}
