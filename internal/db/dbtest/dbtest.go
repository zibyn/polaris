// Package dbtest gives tests their own empty database.
package dbtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Fresh creates an empty database named after the test on
// POLARIS_TEST_DATABASE_URL's server, or skips the test when it is unset.
func Fresh(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("POLARIS_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("POLARIS_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx) //nolint:errcheck
	// t.Name() is unique inside one test binary, not across them: `go test
	// ./...` runs packages in parallel against the same server, so two tests
	// with the same name would drop each other's database (DROP ... WITH
	// FORCE). Prefix the package directory.
	_, file, _, _ := runtime.Caller(1)
	name := dbName("t_" + filepath.Base(filepath.Dir(file)) + "_" + t.Name())
	if _, err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// dbName fits name in Postgres's 63 bytes: a longer one is cut and gets a
// hash of the whole, so tests sharing a long prefix stay apart.
func dbName(name string) string {
	if len(name) <= 63 {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return strings.ToValidUTF8(name[:54], "") + "_" + hex.EncodeToString(sum[:4])
}

// Relapse recomputes sessions.lapses_at the way oidcstore/session.LapsesAt
// sets it, for a test that moved last_seen_at or auth_time by hand. It stays
// a query string so table tests can run it as any other Session write.
const Relapse = "UPDATE sessions SET lapses_at = CASE WHEN last_seen_at + idle_timeout < auth_time + max_lifetime THEN last_seen_at + idle_timeout ELSE auth_time + max_lifetime END"
