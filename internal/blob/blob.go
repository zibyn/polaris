// Package blob is the blob store adapter (ADR 0020): bytes by key, knowing
// nothing of what they are for. Only the PG backend exists.
package blob

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/zibyn/polaris/internal/db/sqlc"
)

// ErrNotFound is a key with no blob.
var ErrNotFound = errors.New("blob not found")

type Store interface {
	// Put writes b under key, replacing what was there.
	Put(ctx context.Context, key string, b []byte, contentType string) error
	// Get reads the blob under key, or ErrNotFound.
	Get(ctx context.Context, key string) (b []byte, contentType string, err error)
	// Delete removes the blob under key; a missing one is no error.
	Delete(ctx context.Context, key string) error
}

// PG keeps blobs in the blobs table. Built on a transaction's Queries, its
// writes commit or roll back with the caller's.
type PG struct{ q *sqlc.Queries }

var _ Store = PG{}

func NewPG(q *sqlc.Queries) PG { return PG{q} }

func (p PG) Put(ctx context.Context, key string, b []byte, contentType string) error {
	return p.q.PutBlob(ctx, sqlc.PutBlobParams{Key: key, ContentType: contentType, Bytes: b})
}

func (p PG) Get(ctx context.Context, key string) ([]byte, string, error) {
	r, err := p.q.GetBlob(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	return r.Bytes, r.ContentType, err
}

func (p PG) Delete(ctx context.Context, key string) error { return p.q.DeleteBlob(ctx, key) }

// Public adds route (a GET pattern with {key}) serving the blobs under prefix
// publicly, cached for good (a new upload is a new key): store is read at
// prefix + key, extra headers are added (a Logo's sandbox CSP), and
// Content-Type comes from the blob. A missing blob is 404; a store error is
// 503.
func Public(mux *http.ServeMux, route, prefix string, store Store, extra http.Header) {
	mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
		b, contentType, err := store.Get(r.Context(), prefix+r.PathValue("key"))
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		} else if err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		for k, vs := range extra {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		_, _ = w.Write(b)
	})
}
