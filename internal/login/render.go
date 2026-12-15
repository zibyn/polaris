package login

import (
	"cmp"
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/zibyn/polaris/internal/brand"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login/flow"
	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/passkey"
	"github.com/zibyn/polaris/internal/provider"
	"github.com/zibyn/polaris/internal/twofactor"
)

type logoutPage struct{ Action, Name string }

type loginPage struct {
	Client, Action, Error string
	Terms                 sqlc.TermsRow
	// TwoFactor: a User past the first factor must pass 两步验证 with a TOTP
	// code, a Passkey, a code factor, or a 恢复码 on the Recovery form.
	// HasTOTP: they have a TOTP. Recovery: the User asked for the 恢复码
	// form (?recovery), the recovery path, never the default.
	TwoFactor, Recovery, HasTOTP bool
	// Codes: the code factors the 两步验证 step offers, each a button that
	// sends one; CodeFactor: the one just sent, whose code the step takes.
	// Excluded: no verification factor is offered in this login (none usable,
	// or all were left out: the first factor's own channel), so only a
	// 恢复码 goes on.
	Codes      []twofactor.CodeTarget
	CodeFactor string
	Excluded   bool
	// SetPassword: a 待激活 User must replace the admin's initial password
	// before anything else happens (ADR 0016).
	SetPassword bool
	// Consent: a signed-in User must agree to new terms before going on;
	// then Bind: they must bind a phone number.
	Consent, Bind bool
	// CodeKinds names what codes can go to ("手机号", "邮箱" or both); empty
	// when no Channel is enabled. IdentifierLabel adds usernames when
	// PasswordOn: password login is not off.
	CodeKinds, IdentifierLabel string
	PasswordOn                 bool
	// Providers are the buttons of the first step.
	Providers []provider.Button
	// The steps: the first asks for an Identifier, then a code was sent to
	// it (CodeSent) or it was a Username, which takes a password.
	// PasswordForm takes both at once.
	Identifier   string
	CodeSent     bool
	Username     string
	PasswordForm bool
	// Passkey, on the first step: the assertion options embedded in the
	// page, which drive the identifier field's conditional UI, the
	// 使用 Passkey 登录 button and the hidden form their response posts. On
	// the 两步验证 step: the User's own Passkeys, behind 使用 Passkey.
	Passkey template.JS
}

func (s *Service) render(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client, p loginPage) (goidc.Status, error) {
	p.Client, p.Action = c.Name, "/authorize/"+as.ID
	ctx := r.Context()
	if pl := pendingOf(as); pl != nil {
		what, err := s.flow.NextStep(ctx, pl.Sub, pl.AMR, pl.Session != "")
		if err != nil {
			return goidc.StatusFailure, err
		}
		switch what {
		case flow.StepSetPassword:
			p.SetPassword = true
		case flow.StepTwoFactor:
			p.TwoFactor = true
		case flow.StepPhone:
			p.Bind = true
		case flow.StepConsent:
			p.Consent = true
		case flow.StepDone:
			// Nothing left (the admin changed the policy meanwhile): the
			// consent page, with no terms to tick, just lets the User go on.
			p.Consent = true
		}
	}
	terms, err := s.q.Terms(ctx)
	if err != nil {
		return goidc.StatusFailure, err
	}
	l := pickLang(r, as.UILocales)
	// English pages link the English terms where there are any; the version
	// agreed to is the same.
	if l == langEN {
		terms.TermsUrl, terms.PrivacyUrl = cmp.Or(terms.TermsUrlEn, terms.TermsUrl), cmp.Or(terms.PrivacyUrlEn, terms.PrivacyUrl)
	}
	p.Terms = terms
	// What the first step offers is what this Application allows (ADR 0027);
	// binding a phone number is not a login method, and goes on regardless.
	m, err := s.flow.Methods(ctx, c.ID)
	if err != nil {
		return goidc.StatusFailure, err
	}
	if m.None() && p.firstStep() {
		s.page(w, r, as.UILocales, c.ID, http.StatusForbidden, "message", flow.ErrNoMethod)
		return goidc.StatusPending, nil
	}
	p.PasswordOn = m.Offers(identity.MethodPassword)
	kinds, err := s.q.ChannelKinds(ctx)
	if err != nil {
		return goidc.StatusFailure, err
	}
	if !p.Bind {
		kinds = slices.DeleteFunc(kinds, func(k string) bool { return !m.Offers(identity.CodeMethod(k)) })
	}
	switch {
	case p.Bind && !slices.Contains(kinds, "phone"):
		p.Error = "需要绑定手机号，但未配置短信验证码，请联系管理员"
	case p.Bind || slices.Equal(kinds, []string{"phone"}):
		p.CodeKinds = "手机号"
	case slices.Equal(kinds, []string{"email"}):
		p.CodeKinds = "邮箱"
	case len(kinds) == 2:
		p.CodeKinds = "手机号或邮箱"
	}
	p.IdentifierLabel = p.CodeKinds
	if pendingOf(as) == nil && !p.TwoFactor && !p.SetPassword {
		if p.Providers, err = s.providers.Buttons(ctx); err != nil {
			return goidc.StatusFailure, err
		}
		p.Providers = slices.DeleteFunc(p.Providers, func(b provider.Button) bool { return !m.Offers(identity.ProviderMethod(b.ID)) })
	}
	if p.PasswordOn && !p.Bind && !p.SetPassword {
		p.IdentifierLabel = strings.Replace(p.CodeKinds, "或", "、", 1) + "或用户名"
	}
	// The first step carries Passkey assertion options, and a fresh challenge
	// in the store: what makes an assertion for a page already left behind
	// fail. Later steps (code, password, consent, bind) carry none; the 两步验证 one its own, below.
	// With Passkey login off the page carries none either: no conditional UI,
	// no 「使用 Passkey 登录」 button, and no webauthn autocomplete hint
	// (docs/spec/consoles.md#设置).
	if p.firstStep() {
		if m.Offers(identity.MethodPasskey) {
			options, challenge, err := s.passkeys.LoginOptions(ctx)
			if err != nil {
				return goidc.StatusFailure, err
			}
			if as.Store == nil {
				as.Store = map[string]any{}
			}
			as.Store[storePasskeyChallenge] = challenge
			p.Passkey = template.JS(options)
		}
	}
	// The 两步验证 step carries options naming the User's own Passkeys, if
	// they have any and Passkey login is on (ADR 0037).
	if pl := pendingOf(as); p.TwoFactor && pl != nil {
		offered, err := s.secondFactor.Offered(ctx, pl.Sub, pl.AMR)
		if err != nil {
			return goidc.StatusFailure, err
		}
		p.HasTOTP, p.Excluded = offered.HasTOTP, offered.Excluded
		if p.Codes, err = s.secondFactor.CodeTargets(ctx, pl.Sub, offered.Factors); err != nil {
			return goidc.StatusFailure, err
		}
		options, challenge, err := s.secondFactor.BeginPasskey(ctx, pl.Sub)
		switch {
		case err == nil:
			as.Store[storePasskeyChallenge] = challenge
			p.Passkey = template.JS(options)
		case !errors.Is(err, passkey.ErrNoPasskeys) && !errors.Is(err, passkey.ErrOff):
			return goidc.StatusFailure, err
		}
	}
	s.page(w, r, as.UILocales, c.ID, http.StatusOK, "login", p)
	return goidc.StatusPending, nil
}

// firstStep reports whether the page shows a form that starts a login: the
// identifier one, or the username and password one an instance without
// Channels offers. A Passkey can start a login from either.
func (p loginPage) firstStep() bool {
	return !p.TwoFactor && !p.Consent && !p.Bind && !p.SetPassword && !p.CodeSent &&
		(p.Username == "" || p.PasswordForm)
}

// renderError shows an authorization error that cannot go back to the
// Application (unknown client, bad redirect_uri).
func (s *Service) renderError(w http.ResponseWriter, r *http.Request, err error) error {
	msg := "请求无效"
	var oidcErr goidc.Error
	if errors.As(err, &oidcErr) {
		msg = oidcErr.Description
	}
	s.page(w, r, "", "", http.StatusBadRequest, "message", msg)
	return nil
}

// page renders the hosted page name for a request of the Application
// clientID with its ui_locales: in the language they and Accept-Language
// pick, under its 品牌. Both "" for a page outside any Application's login.
func (s *Service) page(w http.ResponseWriter, r *http.Request, uiLocales, clientID string, status int, name string, data any) {
	page(w, pickLang(r, uiLocales), s.brand(r.Context(), clientID), status, name, data)
}

// chrome is what a hosted page shows around its form: its title and the
// 品牌 (ADR 0028). The zero brand, with Name Polaris, is the plain Polaris one.
type chrome struct {
	Title, Name string
	// Branded: some item of the brand is set, and the Polaris mark and
	// 「由 Polaris 提供安全登录」 go.
	Branded bool
	Logo    string // the Logo's path, also the favicon
	Palette template.CSS
}

// titles are the pages' titles; the message page's is the brand name.
var titles = map[string]string{"login": "登录", "setup": "首次引导", "invite": "设置密码", "denied": "没有权限", "logout": "退出登录"}

// brand is the chrome of the Application clientID's pages. One it cannot
// read is the plain Polaris one: the page still shows.
func (s *Service) brand(ctx context.Context, clientID string) chrome {
	b, err := s.q.Brand(ctx, clientID)
	if err != nil {
		slog.Error("brand", "err", err)
	}
	c := chrome{Name: cmp.Or(b.Name, "Polaris"), Branded: b != sqlc.BrandRow{}}
	if b.Logo != "" {
		c.Logo = brand.LogoPath(strings.TrimPrefix(b.Logo, brand.KeyPrefix))
	}
	if b.Color != "" {
		c.Palette = brand.Palette(b.Color)
	}
	return c
}

func page(w http.ResponseWriter, l lang, c chrome, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.WriteHeader(status)
	c.Title = cmp.Or(l.text(titles[name]), c.Name)
	for _, t := range []struct {
		name string
		data any
	}{{"head", c}, {name, data}, {"foot", c}} {
		if err := pages[l].ExecuteTemplate(w, t.name, t.data); err != nil {
			slog.Error("render", "page", name, "err", err)
			return
		}
	}
}
