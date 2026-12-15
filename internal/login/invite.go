package login

import (
	"errors"
	"net/http"
	"time"

	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/twofactor"
)

type inviteForm struct {
	Token, Error string
}

// invitePage is where a 注册邀请 link lands. A link that was used, revoked or
// has expired says so in the words of ErrInviteSpent and points at the admin;
// it is not the 验证码 failure wording, because no code is involved.
func (s *Service) invitePage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	live, err := s.ids.InviteLive(r.Context(), token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !live {
		s.page(w, r, "", "", http.StatusNotFound, "message", identity.ErrInviteSpent.Error())
		return
	}
	s.page(w, r, "", "", http.StatusOK, "invite", inviteForm{Token: token})
}

// acceptInvite is 接受: the password the User sets is their own — the admin
// never saw it — and the browser is signed in on the spot, so the Application
// they came from goes on without a second login. The mailbox is what the link
// proved, so amr is the same otp a code to an email gives (RFC 8176).
func (s *Service) acceptInvite(w http.ResponseWriter, r *http.Request) {
	form := inviteForm{Token: r.PostFormValue("token")}
	if err := s.origin.Check(r); err != nil {
		form.Error = "请从邀请链接打开本页"
		s.page(w, r, "", "", http.StatusForbidden, "invite", form)
		return
	}
	sub, err := s.ids.AcceptInvite(r.Context(), form.Token, r.PostFormValue("password"))
	var invalid identity.Invalid
	switch {
	case errors.Is(err, identity.ErrInviteSpent):
		// Spent, revoked, expired or disabled: all of them are "this link is
		// no good, ask your admin", and telling them apart helps nobody.
		s.page(w, r, "", "", http.StatusNotFound, "message", err.Error())
		return
	case errors.As(err, &invalid):
		form.Error = invalid.Error()
		s.page(w, r, "", "", http.StatusOK, "invite", form)
		return
	case err != nil:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// A Session starts here only when nothing else stands between the User and
	// one. An invite link proves the same thing an emailed code does, so it
	// earns the same session a code login does and no more: 两步验证, 绑手机号
	// and 同意协议 come first, as they do for every other first factor. With
	// anything left, the account center's own sign-in runs it — the password
	// they just set is what they use.
	amr := []string{twofactor.FactorEmail.AMR()}
	what, err := s.flow.NextStep(r.Context(), sub, amr, false)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if what == flow.StepDone {
		if _, err := s.newSession(w, r, identity.AccountClientID, sub, time.Now(), amr, identity.MethodEmail); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}
