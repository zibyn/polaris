// Package flow holds the authentication flow rules the hosted login pages
// and the direct auth API share: the order of the steps after the first
// factor, the login methods an Application allows, and account deletion.
package flow

import (
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"time"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/provider"
	"github.com/zibyn/polaris/internal/twofactor"
)

// Step is what still stands between a User past the first factor and a
// Session, in the order every login runs it (ADR 0016); it serializes as a
// string.
type Step string

const (
	StepDone        Step = ""
	StepSetPassword Step = "password"
	StepTwoFactor   Step = "two_factor"
	StepPhone       Step = "phone"
	StepConsent     Step = "consent"
)

// Constants shared by both transports: values stored in a grant, the amr of
// a Provider login, and the errors they report.
const (
	StoreAuthTime = "auth_time"
	StoreAMR      = "amr"
	// AMRFed marks a login through a Provider (docs/spec/protocol.md).
	AMRFed = "fed"
	// ErrNoMethod is reported when an Application allows no login method.
	ErrNoMethod = "该应用没有可用的登录方式，请联系管理员"
	// ErrNoRole is reported when the Application requires a Role and the User
	// holds none.
	ErrNoRole = "the User holds no Role on the Application's API"
)

var (
	ErrMethodNotAllowed = identity.Invalid("该应用不支持这种登录方式")
	// ErrNotOffered is a code factor the second step of this login does not
	// offer: not added, its Channel gone, or the first factor's own channel.
	ErrNotOffered identity.Invalid = "这次登录不能用这种方式完成两步验证"
)

// Pending is a login past its first factor with a step still to take: the
// hosted page keeps it in the AuthnSession store, the direct auth API in its
// auth_session.
type Pending struct {
	Sub          string   `json:"sub"`
	AuthTimeUnix int64    `json:"auth_time"`
	AMR          []string `json:"amr"`
	Method       string   `json:"method,omitempty"` // the login method (ADR 0027)
	// Session: the browser Session the User already had (hosted page only).
	Session string `json:"session,omitempty"`
	// Step: the one step still to take. Failures: wrong second-step codes
	// so far.
	Step     Step `json:"step,omitempty"`
	Failures int  `json:"failures,omitempty"`
}

func NewPending(sub string, authTime time.Time, amr []string, method string, what Step) *Pending {
	return &Pending{Sub: sub, AuthTimeUnix: authTime.Unix(), AMR: amr, Method: method, Step: what}
}

// CurrentStep is the pending login's step; a nil pending login has none left.
func (p *Pending) CurrentStep() Step {
	if p == nil {
		return StepDone
	}
	return p.Step
}

func (p *Pending) AuthTime() time.Time { return time.Unix(p.AuthTimeUnix, 0) }

// Missed counts a wrong second-step code, and reports whether that was the
// last of twofactor.SecondStepTries the login has.
func (p *Pending) Missed() bool {
	return twofactor.CountWrong(&p.Failures)
}

// Hash is the SHA-256 of an opaque token, as Sessions and auth_sessions
// store it.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// DeviceContext is the request's context carrying the device a Session is
// used from.
func DeviceContext(r *http.Request) context.Context {
	return oidcstore.WithDevice(r.Context(), identity.ClientIP(r), r.UserAgent())
}

// Methods are the login methods open on one Application (ADR 0027): the
// hosted page and the direct auth API both ask here, and nowhere else reads
// the instance's switches to decide what a login may use.
type Methods sqlc.LoginMethodsRow

// Offers reports whether a login may use method now: the instance has it on
// and the Application, unless it follows the instance, names it.
func (m Methods) Offers(method string) bool { return slices.Contains(m.Open, method) }

// Admits reports whether method is within the Application's own set; one
// that follows the instance admits any. A Session (单点登录) is checked this
// way, as turning a method off later does not end the Sessions it made; so is
// the direct auth API, whose methods report their own instance switch.
func (m Methods) Admits(method string) bool { return !m.Own || m.Offers(method) }

// None reports whether the Application's own set and the instance's have
// nothing in common: nobody can sign in to it.
func (m Methods) None() bool { return m.Own && len(m.Open) == 0 }

// Flow is the shared auth flow logic bound to the stores it reads and acts
// on.
type Flow struct {
	q         *sqlc.Queries
	ids       *identity.Store
	twoFactor *twofactor.Store
	providers *provider.Store
}

func New(q *sqlc.Queries, ids *identity.Store, twoFactor *twofactor.Store, providers *provider.Store) *Flow {
	return &Flow{q: q, ids: ids, twoFactor: twoFactor, providers: providers}
}

func (f *Flow) Methods(ctx context.Context, clientID string) (Methods, error) {
	m, err := f.q.LoginMethods(ctx, clientID)
	return Methods(m), err
}

// needsTwoFactor reports whether sub, signed in with amr, must still enter a
// TOTP code or a 恢复码: 两步验证 is on and not yet passed.
func (f *Flow) needsTwoFactor(ctx context.Context, sub string, amr []string) (bool, error) {
	if slices.Contains(amr, twofactor.AMRMFA) {
		return false, nil
	}
	return f.twoFactor.On(ctx, sub)
}

// NextStep reports what sub still has to do to get a Session: 待激活 first,
// then 两步验证, 同意协议 and 绑手机号. alreadySignedIn is a browser Session the
// User already had: it cannot belong to a 待激活 User and has passed 两步验证,
// so those two are skipped, while 同意协议 and 绑手机号 are still checked, as
// they always were for a Session that continues a login.
func (f *Flow) NextStep(ctx context.Context, sub string, amr []string, alreadySignedIn bool) (Step, error) {
	if !alreadySignedIn {
		pending, err := f.ids.Pending(ctx, sub)
		if err != nil {
			return StepDone, err
		}
		if pending {
			return StepSetPassword, nil
		}
		totp, err := f.needsTwoFactor(ctx, sub, amr)
		if err != nil {
			return StepDone, err
		}
		if totp {
			return StepTwoFactor, nil
		}
	}
	consent, err := f.q.NeedsConsent(ctx, sub)
	if err != nil {
		return StepDone, err
	}
	if consent {
		return StepConsent, nil
	}
	phone, err := f.q.NeedsPhone(ctx, sub)
	if err != nil {
		return StepDone, err
	}
	if phone {
		return StepPhone, nil
	}
	return StepDone, nil
}

// MayUse reports whether sub may get tokens for the Application clientID.
// One that requires a Role lets in only a User holding one on its default
// API, read as the access token's roles are (docs/spec/rbac.md).
func (f *Flow) MayUse(ctx context.Context, clientID, sub string) (bool, error) {
	app, err := f.q.Application(ctx, clientID)
	if err != nil || !app.RequireRole || !app.DefaultApi.Valid {
		return err == nil, err
	}
	r, err := f.q.TokenRoles(ctx, sqlc.TokenRolesParams{UserID: sub, Api: app.DefaultApi.String})
	return len(r.Roles) > 0, err
}

// DeleteUser deletes the User by sub (注销), then runs their Providers' unlink
// hooks.
func (f *Flow) DeleteUser(ctx context.Context, sub string) error {
	return f.providers.DeleteUser(ctx, sub, func(ctx context.Context, sub string) error {
		return f.ids.Delete(ctx, sub, audit.User(sub))
	})
}
