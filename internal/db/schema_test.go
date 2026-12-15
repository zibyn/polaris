package db

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/zibyn/polaris/internal/db/dbtest"
)

// The migrated schema obeys ADR 0030 (audit finding 13): no triggers,
// functions, views or generated columns, and only storage defaults: write
// times, the audit log sequence, empty collections, and the singleton
// settings row's id. Every business constant and generated id comes from Go.
func TestSchemaShape(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace ns ON ns.oid = c.relnamespace
		WHERE NOT t.tgisinternal AND ns.nspname = 'public'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d triggers in public schema, want none", n)
	}

	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_proc p
		JOIN pg_namespace ns ON ns.oid = p.pronamespace WHERE ns.nspname = 'public'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d functions in public schema, want none", n)
	}

	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_class c
		JOIN pg_namespace ns ON ns.oid = c.relnamespace
		WHERE ns.nspname = 'public' AND c.relkind IN ('v', 'm')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d views in public schema, want none", n)
	}

	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'public' AND is_generated = 'ALWAYS'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d generated columns, want none", n)
	}

	var pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Errorf("users.pending still exists")
	}

	// Storage defaults that carry no business value.
	allowed := map[string]string{
		"audit_log.id":                           "nextval('audit_log_id_seq'::regclass)",
		"settings.id":                            "true",
		"applications.redirect_uris":             "'{}'::text[]",
		"applications.post_logout_redirect_uris": "'{}'::text[]",
		"applications.apple_app_ids":             "'{}'::text[]",
		"applications.android_apps":              "'[]'::jsonb",
		"passkeys.transports":                    "'{}'::text[]",
		"audit_log.detail":                       "'{}'::jsonb",
		"users.profile":                          "'{}'::jsonb",
	}
	rows, err := pool.Query(ctx, `SELECT table_name, column_name, column_default, data_type
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version'
		  AND column_default IS NOT NULL
		ORDER BY table_name, column_name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var table, column, def, typ string
		if err := rows.Scan(&table, &column, &def, &typ); err != nil {
			t.Fatal(err)
		}
		key := table + "." + column
		if want, ok := allowed[key]; ok {
			if def != want {
				t.Errorf("%s default = %s, want %s", key, def, want)
			}
			continue
		}
		if typ == "timestamp with time zone" && (def == "now()" || def == "clock_timestamp()") {
			continue // write time, a storage fact
		}
		t.Errorf("unexpected column default: %s = %s (%s)", key, def, typ)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// Upgrading to the storage-only schema keeps an existing PoW secret: old
// replicas still hold it in memory during a rolling upgrade, and pow.New
// generates one only when the column is empty.
func TestMigrationKeepsPoWSecret(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer sqlDB.Close() //nolint:errcheck
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 57); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE settings SET pow_secret = 'keep'"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := pool.QueryRow(ctx, "SELECT pow_secret FROM settings").Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if secret != "keep" {
		t.Errorf("pow_secret after Up = %q, want keep", secret)
	}
}

// The new migration's Down brings back the old shape: the generated pending
// column, the business defaults and the generated ids.
func TestMigrationDownRestoresOldShape(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE settings SET password_login = 'off', pow_secret = 'keep'"); err != nil {
		t.Fatal(err)
	}
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer sqlDB.Close() //nolint:errcheck
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Down(ctx); err != nil {
		t.Fatal(err)
	}
	var generated string
	if err := pool.QueryRow(ctx, `SELECT is_generated FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'pending'`).Scan(&generated); err != nil {
		t.Fatal(err)
	}
	if generated != "ALWAYS" {
		t.Errorf("users.pending after Down is_generated = %q, want ALWAYS", generated)
	}
	for _, tc := range []struct{ table, column, want string }{
		{"users", "status", "'active'::text"},
		{"settings", "password_login", "'on'::text"},
		{"applications", "refresh_tokens", "true"},
		{"applications", "token_auth_method", "'client_secret_basic'::text"},
		{"roles", "default_role", "false"},
		{"identifiers", "second_factor", "false"},
		{"webhook_deliveries", "kind", "'webhook'::text"},
	} {
		var def string
		if err := pool.QueryRow(ctx, `SELECT column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`, tc.table, tc.column).Scan(&def); err != nil {
			t.Fatal(err)
		}
		if def != tc.want {
			t.Errorf("%s.%s default after Down = %s, want %s", tc.table, tc.column, def, tc.want)
		}
	}
	for _, id := range []struct{ table, column string }{
		{"sessions", "id"}, {"passkeys", "id"}, {"webhook_deliveries", "id"},
	} {
		var def string
		if err := pool.QueryRow(ctx, `SELECT column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`, id.table, id.column).Scan(&def); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(def, "gen_random_uuid") {
			t.Errorf("%s.%s default after Down = %q, want gen_random_uuid", id.table, id.column, def)
		}
	}
	var secret string
	if err := pool.QueryRow(ctx, "SELECT pow_secret FROM settings").Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if secret != "keep" {
		t.Errorf("pow_secret after Down = %q, want keep", secret)
	}

	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Errorf("users.pending came back after the migration was re-applied")
	}
}
