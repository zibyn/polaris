package direct

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/oidcstore"
)

// deleteAccount is account deletion for Apps: the App's access token, issued
// in a Session the User signed in to within recent, deletes them.
// Errors follow RFC 6750, and RFC 9470 for a sign-in too old.
func (s *Service) deleteAccount(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if time.Since(c.authTime) > oidcstore.AccessTokenTTL {
		writeError(w, &apiError{
			status: http.StatusUnauthorized,
			bearer: `Bearer error="insufficient_user_authentication", error_description="sign in again first", max_age="` + strconv.FormatInt(int64(oidcstore.AccessTokenTTL/time.Second), 10) + `"`,
		})
		return
	}
	err := s.flow.DeleteUser(r.Context(), c.sub)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, identity.ErrLastOwner):
		writeError(w, &apiError{status: http.StatusConflict, Code: "invalid_request", Description: err.Error()})
	default:
		slog.Error("delete account", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
	}
}
