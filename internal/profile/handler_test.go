package profile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zibyn/polaris/internal/blob"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/db/sqlc"
)

// /avatars/{key} serves the avatar blob under avatar/ publicly and for good;
// a request errors 503 when the database is unreachable.
func TestAvatarHandler(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	q := sqlc.New(pool)
	if err := blob.NewPG(q).Put(ctx, keyPrefix+"A", []byte("jpgdata"), "image/jpeg"); err != nil {
		t.Fatal(err)
	}
	if err := blob.NewPG(q).Put(ctx, "other", []byte("secret"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(pool, "https://id.example").Register(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/avatars/A", nil))
	if rec.Code != 200 || rec.Body.String() != "jpgdata" ||
		rec.Header().Get("Content-Type") != "image/jpeg" ||
		rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Content-Security-Policy") != "" {
		t.Errorf("avatar: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	for _, key := range []string{"other", "nope"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/avatars/"+key, nil))
		if rec.Code != 404 {
			t.Errorf("/avatars/%s: %d, want 404", key, rec.Code)
		}
	}

	req := httptest.NewRequest("GET", "/avatars/A", nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req.WithContext(canceled))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("database down: %d, want 503", rec.Code)
	}
}
