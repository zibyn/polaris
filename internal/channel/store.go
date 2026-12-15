package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/pluginconfig"
)

// ErrNotConfigured: no Channel is enabled for that Identifier kind.
var ErrNotConfigured = errors.New("channel not configured")

// Store keeps the enabled Channel of each Identifier kind in PG.
type Store struct {
	pool    *pgxpool.Pool
	keyring *crypt.Keyring
}

func NewStore(pool *pgxpool.Pool, keyring *crypt.Keyring) *Store {
	return &Store{pool: pool, keyring: keyring}
}

// Settings are a kind's Channel as an admin may read them: secret fields
// show only when they were last set.
type Settings struct {
	Kind   string `json:"kind" enum:"phone,email"`
	Plugin string `json:"plugin"`
	pluginconfig.Settings
	UpdatedAt time.Time `json:"updatedAt"`
}

func (s *Store) List(ctx context.Context) ([]Settings, error) {
	rows, err := sqlc.New(s.pool).ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := []Settings{}
	for _, r := range rows {
		c := Settings{Kind: r.Kind, Plugin: r.Plugin, UpdatedAt: r.UpdatedAt.Time}
		if err := c.Load(r.Config, r.Secrets); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Put enables plugin for kind with config. An empty secret field keeps the
// stored value, so the console never needs to read secrets back; switching
// plugin drops the old plugin's secrets. Audited as done by by.
func (s *Store) Put(ctx context.Context, kind, plugin string, config map[string]string, by audit.Actor) error {
	p := Get(plugin)
	if p == nil {
		return identity.Invalid("没有这个 Channel 插件:" + plugin)
	}
	if !slices.Contains(p.Kinds, kind) {
		return identity.Invalid(p.Name + " 不能投递到这类 Identifier")
	}
	return db.Retry(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		var old string
		var version int64 // 0: not saved yet
		if r, err := q.GetChannel(ctx, kind); err == nil {
			old, version = r.Plugin, r.Version
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		stored := map[string]string{}
		if old == plugin {
			var err error
			if stored, err = s.secrets(ctx, q, kind, plugin); err != nil {
				return err
			}
		} else if err := q.DeleteChannelSecrets(ctx, kind); err != nil {
			return err
		}

		js, fresh, err := pluginconfig.Check(p.Fields, config, stored, nil, pluginconfig.Rules{},
			func(full map[string]string) error {
				_, err := p.New(full)
				return err
			})
		if err != nil {
			return err
		}
		if n, err := q.SaveChannel(ctx, sqlc.SaveChannelParams{Kind: kind, Plugin: plugin, Config: js, Version: version}); err != nil {
			return err
		} else if n == 0 {
			return db.ErrConflict // the secrets read above may be another plugin's now
		}
		secrets := pluginconfig.NewSecrets(s.keyring, "channel", kind, plugin)
		if err := secrets.Write(fresh, func(field string, sealed []byte) error {
			return q.PutChannelSecret(ctx, sqlc.PutChannelSecretParams{Kind: kind, Field: field, Value: sealed})
		}); err != nil {
			return err
		}
		detail := by.Detail(map[string]string{"kind": kind})
		return q.Audit(ctx, sqlc.AuditParams{Event: "channel.saved", Detail: detail})
	})
}

// Delete turns off codes of kind, audited as done by by.
func (s *Store) Delete(ctx context.Context, kind string, by audit.Actor) error {
	return sqlc.New(s.pool).DeleteChannel(ctx, sqlc.DeleteChannelParams{Kind: kind, ByID: by.ID, ByType: by.Type})
}

// Channel returns the enabled Channel for kind, or ErrNotConfigured.
// ponytail: reads PG on every send; cache for a few seconds if sends get busy.
func (s *Store) Channel(ctx context.Context, kind string) (Channel, error) {
	q := sqlc.New(s.pool)
	r, err := q.GetChannel(ctx, kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotConfigured
	} else if err != nil {
		return nil, err
	}
	p := Get(r.Plugin)
	if p == nil {
		return nil, fmt.Errorf("channel plugin %q is not in this build", r.Plugin)
	}
	config, err := s.secrets(ctx, q, kind, r.Plugin)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(r.Config, &config); err != nil {
		return nil, err
	}
	return p.New(config)
}

// secrets opens kind's stored secret fields.
func (s *Store) secrets(ctx context.Context, q *sqlc.Queries, kind, plugin string) (map[string]string, error) {
	rows, err := q.ChannelSecrets(ctx, kind)
	if err != nil {
		return nil, err
	}
	sealed := make([]pluginconfig.Sealed, len(rows))
	for i, r := range rows {
		sealed[i] = pluginconfig.Sealed{Field: r.Field, Value: r.Value}
	}
	return pluginconfig.NewSecrets(s.keyring, "channel", kind, plugin).Open(sealed)
}
