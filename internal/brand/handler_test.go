package brand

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

// /brand-logos/{key} serves the Logo blob under brand/ publicly and for good,
// sandboxed so an SVG's scripts cannot run; a database error is 503.
func TestLogoHandler(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	q := sqlc.New(pool)
	if err := blob.NewPG(q).Put(ctx, KeyPrefix+"L", []byte("<svg/>"), "image/svg+xml"); err != nil {
		t.Fatal(err)
	}
	if err := blob.NewPG(q).Put(ctx, "other", []byte("secret"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Serve(mux, q)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/brand-logos/L", nil))
	if rec.Code != 200 || rec.Body.String() != "<svg/>" ||
		rec.Header().Get("Content-Type") != "image/svg+xml" ||
		rec.Header().Get("Content-Security-Policy") != "sandbox" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("logo: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	for _, key := range []string{"other", "nope"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/brand-logos/"+key, nil))
		if rec.Code != 404 {
			t.Errorf("/brand-logos/%s: %d, want 404", key, rec.Code)
		}
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/brand-logos/L", nil).WithContext(canceled))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("database down: %d, want 503", rec.Code)
	}
}
