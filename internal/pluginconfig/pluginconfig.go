// Package pluginconfig is the configuration shape and rules Channel and
// Provider plugins share: the fields an admin fills in, their validation, and
// secret fields sealed with the master key under the plugin's scope.
package pluginconfig

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/urlcheck"
)

// Field is one setting a plugin needs. The console renders a form from them.
type Field struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// An HTML input type, so the browser checks the value too.
	Type     string `json:"type" enum:"text,number,url"`
	Secret   bool   `json:"secret" doc:"Sealed with the master key and never read back"`
	Optional bool   `json:"optional"`
	Help     string `json:"help,omitempty"`
}

// Check tells the admin what is wrong with v as f's value, if anything.
func (f Field) Check(v string) error {
	switch f.Type {
	case "number":
		if _, err := strconv.Atoi(v); err != nil {
			return identity.Invalid(f.Label + " 须为整数")
		}
	case "url":
		if !urlcheck.Valid(v, urlcheck.Policy{Schemes: []string{"https", "http"}, Host: true}) {
			return identity.Invalid(f.Label + " 须为 http(s) URL")
		}
	}
	return nil
}

// Rules are checks a plugin kind adds on top of its Fields.
type Rules struct {
	// Immutable reports whether the field with key must keep the value it was
	// first stored with. nil: no field is immutable.
	Immutable func(key string) bool
}

// Check validates admin-supplied config against fields. An empty secret field
// keeps the stored value. old is the stored plain config of an existing
// plugin, nil for a new one, and enables Rules.Immutable. checkNew runs the
// plugin's New with the full config, plain and secret values together. It
// returns the JSON of plain settings and the fresh secret fields to seal.
func Check(fields []Field, config, stored, old map[string]string, rules Rules, checkNew func(map[string]string) error) ([]byte, map[string]string, error) {
	plain, full, fresh := map[string]string{}, map[string]string{}, map[string]string{}
	for _, f := range fields {
		v := strings.TrimSpace(config[f.Key])
		switch {
		case f.Secret && v != "":
			fresh[f.Key] = v
		case f.Secret:
			v = stored[f.Key]
		default:
			plain[f.Key] = v
		}
		if old != nil && rules.Immutable != nil && rules.Immutable(f.Key) && v != old[f.Key] {
			return nil, nil, identity.Invalid(f.Label + " 添加后不能修改")
		}
		if v == "" {
			if !f.Optional {
				return nil, nil, identity.Invalid(f.Label + " 必填")
			}
			continue
		}
		if err := f.Check(v); err != nil {
			return nil, nil, err
		}
		full[f.Key] = v
	}
	if checkNew != nil {
		if err := checkNew(full); err != nil {
			return nil, nil, identity.Invalid(err.Error())
		}
	}
	js, err := json.Marshal(plain)
	return js, fresh, err
}

// Settings are a plugin's admin-readable configuration: fields that are not
// secret and when each secret field was last set.
type Settings struct {
	Config  map[string]string    `json:"config" doc:"Fields that are not secret"`
	Secrets map[string]time.Time `json:"secrets" doc:"When each secret field was last set"`
}

// Load fills s from the JSON config and secrets columns a Store row holds.
func (s *Settings) Load(config, secrets []byte) error {
	if err := json.Unmarshal(config, &s.Config); err != nil {
		return err
	}
	return json.Unmarshal(secrets, &s.Secrets)
}

// Scope names the owner of a plugin's secret fields: its parts form the AAD
// prefix ("channel:<kind>:<plugin>" or "provider:<id>"), so a sealed value
// cannot be opened as another plugin's or another field's.
type Scope []string

func (s Scope) aad(field string) []byte {
	return []byte(strings.Join(append(append([]string{}, s...), field), ":"))
}

// Secrets seals and opens a plugin's secret fields under the master key,
// bound to scope in the AAD.
type Secrets struct {
	keyring *crypt.Keyring
	scope   Scope
}

// NewSecrets returns secret storage for keyring under scope parts.
func NewSecrets(keyring *crypt.Keyring, scope ...string) Secrets {
	return Secrets{keyring: keyring, scope: scope}
}

// Sealed is one secret field and its sealed value.
type Sealed struct {
	Field string
	Value []byte
}

// Open opens stored secret fields into their plain values.
func (s Secrets) Open(stored []Sealed) (map[string]string, error) {
	out := map[string]string{}
	for _, r := range stored {
		v, err := s.keyring.Open(r.Value, s.scope.aad(r.Field))
		if err != nil {
			return nil, err
		}
		out[r.Field] = string(v)
	}
	return out, nil
}

// Write seals each fresh secret field and gives it to save.
func (s Secrets) Write(fresh map[string]string, save func(field string, sealed []byte) error) error {
	for field, v := range fresh {
		sealed, err := s.keyring.Seal([]byte(v), s.scope.aad(field))
		if err != nil {
			return err
		}
		if err := save(field, sealed); err != nil {
			return err
		}
	}
	return nil
}
