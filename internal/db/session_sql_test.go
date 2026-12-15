package db_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Session expiry is computed in one Go helper and fed to the writes, and
// ending a Session with its logout fan-out happens in one shared statement
// (ADR 0030, audit finding 11).
func TestSessionSqlSingleDefinition(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("no queries", err)
	}
	live := regexp.MustCompile(`lapses_at\s*>\s*now\(\)`)
	var least, logouts, liveness int
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		least += strings.Count(src, strings.ToUpper("least")+"(")
		logouts += strings.Count(src, "jsonb_build_object('sub', e.user_id, 'sid', e.id)")
		liveness += len(live.FindAllStringIndex(src, -1))
	}
	if least != 0 {
		t.Errorf("%d lapses_at formula(s) in SQL, want them only in the Go helper", least)
	}
	if liveness != 0 {
		t.Errorf("%d session liveness predicate(s) in SQL, want them only in the Go helper", liveness)
	}
	if logouts != 1 {
		t.Errorf("logout enqueue appears %d times in queries, want 1 shared statement", logouts)
	}
}
