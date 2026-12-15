package direct

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/profile"
	"github.com/zibyn/polaris/internal/validation"
)

// setProfile, setAvatar and removeAvatar serve the direct auth API's 用户资料:
// an App's access token changes the User it was issued to, whatever its
// audience, while its Session lives. Each answers with the Profile as it now
// stands.
func (s *Service) profileChange(w http.ResponseWriter, r *http.Request, change func(context.Context, string) error) {
	ctx := r.Context()
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	err := change(ctx, c.sub)
	var p profile.Profile
	if err == nil {
		p, err = s.profiles.Get(ctx, c.sub)
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, p)
	default:
		status, msg, ok := validation.Status(err)
		if !ok {
			slog.Error("direct profile", "err", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeError(w, &apiError{status: status, Code: "invalid_request", Description: msg})
	}
}

func (s *Service) setProfile(w http.ResponseWriter, r *http.Request) {
	s.profileChange(w, r, func(ctx context.Context, sub string) error {
		var body profile.Patch
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
			return profile.Invalid{Status: http.StatusBadRequest, Message: "请求体须为 JSON 对象,如 {\"nickname\": \"...\"}"}
		}
		return s.profiles.Update(ctx, sub, body, audit.User(sub))
	})
}

func (s *Service) setAvatar(w http.ResponseWriter, r *http.Request) {
	s.profileChange(w, r, func(ctx context.Context, sub string) error {
		return s.profiles.SetAvatar(ctx, sub, r.Body, audit.User(sub))
	})
}

func (s *Service) removeAvatar(w http.ResponseWriter, r *http.Request) {
	s.profileChange(w, r, func(ctx context.Context, sub string) error {
		return s.profiles.RemoveAvatar(ctx, sub, audit.User(sub))
	})
}
