package profile

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zibyn/polaris/internal/validation"
)

// 用户资料 refusals are the shared validation error: 400 for a field, 413 for
// an avatar too large, mapped by validation.Status.
func TestProfileErrorsMapToStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
		msg    string
	}{
		"field": {func() error { _, err := (Patch{Name: ptr(strings.Repeat("名", 65))}).params(); return err }(), http.StatusBadRequest, "姓名最多 64 个字符"},
		"image": {ErrNotImage, http.StatusBadRequest, "头像须为 JPEG、PNG 或 WebP 图片"},
		"big":   {ErrImageTooLarge, http.StatusRequestEntityTooLarge, "头像不能超过 5 MB"},
	} {
		status, msg, ok := validation.Status(tc.err)
		if !ok || status != tc.status || msg != tc.msg {
			t.Errorf("%s: %d %q %v, want %d %q", name, status, msg, ok, tc.status, tc.msg)
		}
	}
}
