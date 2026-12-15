package login

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/provider"
	"github.com/zibyn/polaris/internal/twofactor"
)

// authenticate is the hosted login: a live browser Session signs the User in
// silently unless the request demands a fresh login; otherwise the code and
// password forms.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client) (goidc.Status, error) {
	// A login past its first factor goes on only in its own browser.
	if pendingOf(as) != nil && !sameBinder(r, as.Store[storeBinder]) {
		s.page(w, r, as.UILocales, c.ID, http.StatusForbidden, "message", "登录已在其他浏览器中进行，请返回应用重新登录")
		return goidc.StatusPending, nil
	}
	// Only the login form posts to the callback; the authorization request
	// itself may arrive as a cross-site POST.
	if r.Method == http.MethodPost && r.PathValue("callback") != "" {
		return s.submit(w, r, as, c)
	}
	if sub, ok := as.Store[storeFederated].(string); ok && sameBinder(r, as.Store[storeBinder]) {
		method, _ := as.Store[storeMethod].(string)
		return s.login(w, r, as, c, sub, []string{flow.AMRFed}, method, "")
	}
	prompts := strings.Fields(string(as.Prompt))
	none := slices.Contains(prompts, string(goidc.PromptTypeNone))
	if none && len(prompts) > 1 {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "prompt=none cannot be combined with other values")
	}
	sess, err := s.session(w, r)
	if err != nil {
		return goidc.StatusFailure, err
	}
	m, err := s.flow.Methods(r.Context(), c.ID)
	if err != nil {
		return goidc.StatusFailure, err
	}
	// A Session signed in some way this Application does not allow is as
	// good as none: the User signs in again, with a way it does (ADR 0027).
	if sess != nil && !mustLogin(as, sess) && m.Admits(sess.LoginMethod) {
		if none {
			// What complete would show a page for, prompt=none cannot.
			switch what, err := s.flow.NextStep(r.Context(), sess.UserID, sess.Amr, true); {
			case err != nil:
				return goidc.StatusFailure, err
			case what == flow.StepConsent:
				return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInteractionRequired, "the terms must be agreed to first")
			case what == flow.StepPhone:
				return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInteractionRequired, "a phone number must be bound first")
			}
		}
		return s.complete(w, r, as, c, sess.ID, sess.UserID, sess.AuthTime.Time, sess.Amr, sess.LoginMethod)
	}
	if none {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeLoginRequired, "login required")
	}
	// The page's links: ?password for the password form, ?identifier to
	// send a code again.
	q := r.URL.Query()
	return s.render(w, r, as, c, loginPage{PasswordForm: q.Has("password"), Identifier: q.Get("identifier"), Recovery: q.Has("recovery")})
}

// mustLogin reports whether the request rules out the existing Session.
// prompt=select_account counts as login: a browser holds one User.
func mustLogin(as *goidc.AuthnSession, sess *sqlc.TouchSessionRow) bool {
	for _, p := range strings.Fields(string(as.Prompt)) {
		if p == string(goidc.PromptTypeLogin) || p == string(goidc.PromptTypeSelectAccount) {
			return true
		}
	}
	if as.MaxAuthnAgeSecs != nil {
		// max_age=0 is prompt=login (Core errata); otherwise re-auth past the age.
		max := time.Duration(*as.MaxAuthnAgeSecs) * time.Second
		if max == 0 || time.Since(sess.AuthTime.Time) > max {
			return true
		}
	}
	return as.IDTokenHintClaims != nil && as.IDTokenHintClaims.Subject != sess.UserID
}

func (s *Service) submit(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client) (goidc.Status, error) {
	ctx := r.Context()
	form := loginPage{Identifier: r.PostFormValue("identifier"), Username: r.PostFormValue("username"), PasswordForm: r.PostFormValue("mode") == "password"}
	if err := s.origin.Check(r); err != nil {
		form.Error = "请从登录页提交"
		return s.render(w, r, as, c, form)
	}
	pl := pendingOf(as)
	pending := ""
	if pl != nil {
		pending = pl.Sub
	}
	m, err := s.flow.Methods(ctx, c.ID)
	if err != nil {
		return goidc.StatusFailure, err
	}
	terms, err := s.q.Terms(ctx)
	if err != nil {
		return goidc.StatusFailure, err
	}
	// Ticking the box posts the version shown; a stale page agrees to nothing.
	agreed := terms.TermsVersion == "" || r.PostFormValue("agree") == terms.TermsVersion
	// fail shows a mistake on the page, or ends the login on any other error.
	fail := func(err error) (goidc.Status, error) {
		var invalid identity.Invalid
		if !errors.As(err, &invalid) {
			return goidc.StatusFailure, err
		}
		form.Error = invalid.Error()
		return s.render(w, r, as, c, form)
	}

	op := r.PostFormValue("op")
	pendingStep := pl.CurrentStep()
	switch pendingStep {
	case flow.StepSetPassword:
		// 待激活: nothing else before the User sets their own password —
		// except 注销, which is open to them too.
		if op != "set-password" && op != "delete-pending" {
			return s.render(w, r, as, c, loginPage{})
		}
	case flow.StepTwoFactor:
		if !slices.Contains([]string{"totp", "passkey", "send-2fa", "code-2fa"}, op) {
			return s.render(w, r, as, c, loginPage{}) // nothing else before 两步验证
		}
	}
	switch op {
	case "delete-pending":
		// 注销 while 待激活: the User has no token to delete an account
		// with, so they do it from the login they are stuck in (ADR 0016).
		if pendingStep != flow.StepSetPassword {
			break
		}
		if err := s.flow.DeleteUser(ctx, pending); err != nil {
			if errors.Is(err, identity.ErrLastOwner) {
				return goidc.StatusFailure, err
			}
			return fail(err)
		}
		as.Store = nil
		s.page(w, r, as.UILocales, c.ID, http.StatusOK, "message", "账号已注销")
		return goidc.StatusPending, nil

	case "set-password":
		if pendingStep != flow.StepSetPassword {
			break
		}
		// The password path of its own (ADR 0016): the account center's
		// would ask for a recent reauthentication, which a User with 两步验证
		// on is refused, and they would never get past this page.
		if err := s.ids.SetPasswordIfPending(ctx, pending, r.PostFormValue("password")); err != nil {
			return fail(err)
		}
		// No consent and no Session: the pending step asked for nothing but
		// the password, so the terms come next as they always would.
		return s.complete(w, r, as, c, "", pending, pl.AuthTime(), pl.AMR, pl.Method)

	case "send-2fa":
		// A code for 两步验证 goes only when the User asks for it (ADR 0038).
		if pendingStep != flow.StepTwoFactor {
			break
		}
		f := twofactor.Factor(r.PostFormValue("factor"))
		if err := s.secondFactor.SendCode(ctx, pending, pl.AMR, f, identity.ClientIP(r), flow.ErrNotOffered); err != nil {
			return fail(err)
		}
		return s.render(w, r, as, c, loginPage{CodeFactor: string(f)})

	case "totp", "code-2fa":
		if pendingStep != flow.StepTwoFactor {
			break
		}
		recoveryCode := r.PostFormValue("recovery_code")
		form.Recovery = recoveryCode != ""
		attempt := identity.AttemptFrom(r, c.ID)
		var amr []string
		var err error
		if op == "code-2fa" {
			f := twofactor.Factor(r.PostFormValue("factor"))
			form.CodeFactor = string(f)
			amr, err = s.secondFactor.VerifyCode(ctx, attempt, pending, pl.AMR, f, r.PostFormValue("code"), flow.ErrNotOffered)
		} else {
			amr, err = s.secondFactor.VerifyTOTP(ctx, attempt, pending, pl.AMR, r.PostFormValue("totp"), recoveryCode)
		}
		switch {
		case err == nil:
		case errors.Is(err, twofactor.ErrOff): // turned off meanwhile: nothing to enter
			amr = pl.AMR
		case twofactor.Wrong(err):
			if pl.Missed() {
				as.Store = nil
				return s.render(w, r, as, c, loginPage{Error: errTOTPTries.Error()})
			}
			as.Store[storePending] = pl
			return fail(err)
		default:
			return fail(err)
		}
		return s.complete(w, r, as, c, "", pending, pl.AuthTime(), amr, pl.Method)

	case "send":
		kind, value, err := identity.ParseIdentifier(form.Identifier)
		if pending == "" && !agreed {
			return fail(errAgree)
		}
		if err != nil && pending == "" && !codeLike.MatchString(strings.TrimSpace(form.Identifier)) {
			// Not shaped like a phone number or email: a username, which
			// signs in by password. Whether it exists is not told.
			if !m.Offers(identity.MethodPassword) {
				return fail(errNoCode)
			}
			form.Username, form.Identifier = strings.TrimSpace(form.Identifier), ""
			return s.render(w, r, as, c, form)
		}
		if err == nil && pending != "" && kind != "phone" {
			err = identity.ErrPhone
		}
		if err == nil && pending == "" && !m.Offers(identity.CodeMethod(kind)) {
			err = flow.ErrMethodNotAllowed
		}
		if err == nil {
			err = s.pow.Verify(ctx, r.PostFormValue("altcha"))
		}
		if err == nil && pending == "" {
			err = s.ids.MaySignUp(ctx, value)
		}
		if err == nil {
			err = s.codes.Send(ctx, kind, value, identity.ClientIP(r))
		}
		if err != nil {
			return fail(err)
		}
		if as.Store == nil {
			as.Store = map[string]any{}
		}
		as.Store[storeCodeSent] = value
		form.Identifier, form.CodeSent = value, true
		return s.render(w, r, as, c, form)

	case "resend":
		// 重新获取 sends again to the Identifier this login already had a
		// code sent to. No second PoW: the value is fixed, and the
		// per-Identifier send limits still apply. Whatever identifier the
		// form posted is ignored, so a resend cannot be turned into a send
		// to someone else.
		sent, _ := as.Store[storeCodeSent].(string)
		kind, value, err := identity.ParseIdentifier(sent)
		if err != nil {
			return s.render(w, r, as, c, loginPage{})
		}
		form.Identifier, form.CodeSent = value, true
		if pending == "" {
			if !m.Offers(identity.CodeMethod(kind)) {
				return fail(flow.ErrMethodNotAllowed)
			}
			if err := s.ids.MaySignUp(ctx, value); err != nil {
				return fail(err)
			}
		}
		if err := s.codes.Send(ctx, kind, value, identity.ClientIP(r)); err != nil {
			return fail(err)
		}
		return s.render(w, r, as, c, form)

	case "verify":
		form.CodeSent = true
		kind, value, err := identity.ParseIdentifier(form.Identifier)
		if err != nil {
			return fail(err)
		}
		if pending == "" && !agreed {
			return fail(errAgree)
		}
		if err := s.ids.Code(ctx, identity.AttemptFrom(r, c.ID), value, pending, func() error { return s.codes.Check(ctx, value, r.PostFormValue("code")) }); err != nil {
			return fail(err)
		}
		if pending != "" {
			if kind != "phone" {
				return fail(identity.ErrPhone)
			}
			if err := s.ids.AddIdentifier(ctx, pending, kind, value); err != nil {
				return fail(err)
			}
			return s.complete(w, r, as, c, pl.Session, pending, pl.AuthTime(), pl.AMR, pl.Method)
		}
		sub, err := s.ids.SignIn(ctx, kind, value)
		if err != nil {
			return fail(err)
		}
		return s.login(w, r, as, c, sub, twofactor.AMRFirstCode(kind), identity.CodeMethod(kind), terms.TermsVersion)

	case "password":
		if pending != "" {
			break
		}
		if !m.Offers(identity.MethodPassword) {
			return fail(flow.ErrMethodNotAllowed)
		}
		if !agreed {
			form.PasswordForm = true // back to the form with the box to tick
			return fail(errAgree)
		}
		// PoW guards against password stuffing (ADR 0014), so before the
		// password is checked and before any failure counts.
		if err := s.pow.Verify(ctx, r.PostFormValue("altcha")); err != nil {
			return fail(err)
		}
		sub, err := s.ids.Password(ctx, identity.AttemptFrom(r, c.ID), form.Username, r.PostFormValue("password"))
		if err != nil {
			return fail(err)
		}
		return s.login(w, r, as, c, sub, twofactor.AMRFirstPassword(), identity.MethodPassword, terms.TermsVersion)

	case "passkey":
		challenge, _ := as.Store[storePasskeyChallenge].(string)
		if pendingStep == flow.StepTwoFactor {
			// 两步验证 with a Passkey of the User's own: no try of the login's
			// nor of 2fa:<sub> spent on a failure (ADR 0037).
			amr, err := s.secondFactor.VerifyPasskey(ctx, pending, pl.AMR, challenge, []byte(r.PostFormValue("passkey")))
			if err != nil {
				return fail(err)
			}
			return s.complete(w, r, as, c, "", pending, pl.AuthTime(), amr, pl.Method)
		}
		if pending != "" {
			break
		}
		in, err := s.passkeys.SignIn(ctx, challenge, []byte(r.PostFormValue("passkey")))
		if err != nil {
			return fail(err)
		}
		// A Passkey verified the User with the device itself: it is 两步验证
		// already, so the amr claim says mfa and TOTP never comes up. The
		// form is the page's own script that posts it — no box was ticked, so
		// no version: the consent step comes after, as for a Provider.
		return s.login(w, r, as, c, in.Sub, twofactor.AMRPasskey(nil, in.BackupEligible), identity.MethodPasskey, "")

	case "provider":
		if pending != "" {
			break
		}
		id := r.PostFormValue("provider")
		if !m.Offers(identity.ProviderMethod(id)) {
			return fail(flow.ErrMethodNotAllowed)
		}
		to, err := s.providers.Begin(ctx, s.issuer, id, as.ID, binder(w, r))
		if errors.Is(err, provider.ErrNotFound) {
			return fail(errNoProvider)
		} else if err != nil {
			slog.Warn("provider login", "provider", id, "err", err)
			return fail(errProviderDown)
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return goidc.StatusPending, nil

	case "consent":
		if pending == "" {
			break
		}
		if !agreed {
			return fail(errAgree)
		}
		if terms.TermsVersion != "" {
			if err := s.q.RecordConsent(ctx, sqlc.RecordConsentParams{UserID: pending, Version: terms.TermsVersion, ClientID: c.ID}); err != nil {
				return goidc.StatusFailure, err
			}
		}
		return s.complete(w, r, as, c, pl.Session, pending, pl.AuthTime(), pl.AMR, pl.Method)
	}
	return s.render(w, r, as, c, loginPage{})
}

// codeLike is what the page takes for a phone number or email, and runs the
// PoW for; pages.html tests the same.
var codeLike = regexp.MustCompile(`@|^[\d\s+-]+$`)

var (
	errAgree  = identity.Invalid("请先阅读并同意用户协议和隐私政策")
	errNoCode = identity.Invalid("该账号不能用验证码登录")
	// The 5th wrong TOTP code or 恢复码 ends the login.
	errTOTPTries    = identity.Invalid("两步验证错误次数过多，请重新登录")
	errNoProvider   = identity.Invalid("该外部登录方式已停用")
	errProviderDown = identity.Invalid("暂时无法连接该外部登录方式，请稍后重试")
)

// login goes on with a User who just passed the first factor, the login
// method as amr says, having agreed to the terms of version (if any). A
// method the Application does not allow (since the page was shown) signs
// nobody in.
func (s *Service) login(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client, sub string, amr []string, method, version string) (goidc.Status, error) {
	if m, err := s.flow.Methods(r.Context(), c.ID); err != nil {
		return goidc.StatusFailure, err
	} else if !m.Offers(method) {
		as.Store = nil
		return s.render(w, r, as, c, loginPage{Error: flow.ErrMethodNotAllowed.Error()})
	}
	if version != "" {
		if err := s.q.RecordConsent(r.Context(), sqlc.RecordConsentParams{UserID: sub, Version: version, ClientID: c.ID}); err != nil {
			return goidc.StatusFailure, err
		}
	}
	return s.complete(w, r, as, c, "", sub, time.Now(), amr, method)
}

// complete grants sub, unless 待激活, 两步验证, 同意协议 or 绑手机号 still
// stand between them and a Session: those pages come first, in that order.
// Until they are done, the login waits in the AuthnSession store and the
// browser holds no Session; session is empty unless the browser already had
// one (whose login passed 两步验证 already), and the Session starts once
// nothing is left.
func (s *Service) complete(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client, session, sub string, authTime time.Time, amr []string, method string) (goidc.Status, error) {
	// 待激活 comes before 两步验证, 同意协议 and 绑手机号 (ADR 0016), and
	// nextStep owns that order for the direct auth API too. The only evidence
	// so far is that the User knows a password an admin chose, and running the
	// rest of the login on that evidence is what this step refuses.
	//
	// A browser Session already signed in is not re-asked: it cannot exist
	// for a 待激活 User, since they never got past this step.
	what, err := s.flow.NextStep(r.Context(), sub, amr, session != "")
	if err != nil {
		return goidc.StatusFailure, err
	}
	if what != flow.StepDone {
		pl := flow.NewPending(sub, authTime, amr, method, what)
		pl.Session = session
		as.Store = map[string]any{storePending: pl, storeBinder: hex.EncodeToString(flow.Hash(binder(w, r)))}
		return s.render(w, r, as, c, loginPage{})
	}
	if session == "" {
		var err error
		if session, err = s.newSession(w, r, c.ID, sub, authTime, amr, method); err != nil {
			return goidc.StatusFailure, err
		}
	}
	// Turned away only now: the User did sign in, so the browser keeps the
	// Session, and 切换账号 starts over on the login form.
	if ok, err := s.flow.MayUse(r.Context(), c.ID, sub); err != nil {
		return goidc.StatusFailure, err
	} else if !ok {
		if strings.Contains(string(as.Prompt), string(goidc.PromptTypeNone)) {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeAccessDenied, flow.ErrNoRole)
		}
		as.Store = nil
		s.page(w, r, as.UILocales, c.ID, http.StatusForbidden, "denied", loginPage{Client: c.Name, Action: "/authorize/" + as.ID})
		return goidc.StatusPending, nil
	}
	grant(as, session, sub, authTime, amr)
	return goidc.StatusSuccess, nil
}

// binderCookie ties a login past its first factor, or through a Provider,
// to the browser that started it.
const binderCookie = "__Host-login"

// binder returns the browser's binder, giving it one if it has none; one
// per browser, so that logins in several tabs each find theirs.
func binder(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(binderCookie); err == nil && c.Value != "" {
		return c.Value
	}
	v := rand.Text()
	http.SetCookie(w, &http.Cookie{Name: binderCookie, Value: v, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return v
}

// sameBinder reports whether the browser holds the binder stored hashed
// as want.
func sameBinder(r *http.Request, want any) bool {
	c, err := r.Cookie(binderCookie)
	w, _ := want.(string)
	return err == nil && w != "" && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(flow.Hash(c.Value))), []byte(w)) == 1
}

// logout is RP-Initiated Logout: it ends the browser Session, and with it
// the refresh tokens issued under it. Unless the Application proves the
// User with an ID token hint, the User confirms first, so that no other
// site can sign them out.
func (s *Service) logout(w http.ResponseWriter, r *http.Request, ls *goidc.LogoutSession) (goidc.Status, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return goidc.StatusSuccess, nil //nolint:nilerr // no cookie, nothing to end
	}
	sess, err := s.session(w, r)
	if err != nil {
		return goidc.StatusFailure, err
	} else if sess == nil {
		setSessionCookie(w, "", -1) // a dead Session's cookie
		return goidc.StatusSuccess, nil
	}
	hinted := ls.IDTokenHintClaims != nil && ls.IDTokenHintClaims.Subject == sess.UserID
	confirmed := r.Method == http.MethodPost && r.PathValue("callback") != "" &&
		r.PostFormValue("logout") == "1" && s.origin.Check(r) == nil
	if !hinted && !confirmed {
		// It names the brand the User knows the Session by.
		b := s.brand(r.Context(), ls.ClientID)
		page(w, pickLang(r, ls.UILocales), b, http.StatusOK, "logout", logoutPage{Action: "/logout/" + ls.ID, Name: b.Name})
		return goidc.StatusPending, nil
	}
	if err := s.store.EndBrowserSession(r.Context(), flow.Hash(cookie.Value), rand.Text(), "logout", 0); err != nil {
		return goidc.StatusFailure, err
	}
	setSessionCookie(w, "", -1)
	return goidc.StatusSuccess, nil
}

// grant completes the AuthnSession for sub, signed in by the browser Session
// session. With no consent page, every requested scope is granted.
func grant(as *goidc.AuthnSession, session, sub string, authTime time.Time, amr []string) {
	as.Subject = sub
	as.GrantedScopes = as.Scopes
	as.Store = map[string]any{oidcstore.SessionKey: session, flow.StoreAuthTime: authTime.Unix(), flow.StoreAMR: amr}
}

// pendingOf is the hosted page's pending login, or nil. The store comes back
// from JSON as plain maps, so it is decoded again.
func pendingOf(as *goidc.AuthnSession) *flow.Pending {
	v, ok := as.Store[storePending]
	if !ok {
		return nil
	}
	if p, ok := v.(*flow.Pending); ok {
		return p
	}
	b, err := json.Marshal(v)
	var p flow.Pending
	if err != nil || json.Unmarshal(b, &p) != nil || p.Sub == "" {
		return nil
	}
	return &p
}
