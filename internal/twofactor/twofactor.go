// Package twofactor keeps a User's 两步验证: their TOTP Credential
// (RFC 6238 with SHA1, 6 digits and 30-second steps, accepting one step
// either side) and their 恢复码 (docs/spec/identity.md).
package twofactor

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/oidc/goidc"
)

const (
	ErrOn       identity.Invalid = "两步验证已开启"
	ErrOff      identity.Invalid = "两步验证未开启"
	ErrNotBegun identity.Invalid = "请先扫码添加验证器"
	// ErrNoFactor is 两步验证 without a TOTP, from a User with no other
	// factor that counts.
	ErrNoFactor identity.Invalid = "请先添加 Passkey、短信验证或邮箱验证"
	// ErrOnlyWayIn is adding a phone number or email as a factor when it is
	// the User's only way to sign in (ADR 0038).
	ErrOnlyWayIn identity.Invalid = "这是你唯一的登录方式,用它做两步验证起不到保护作用,请先设置密码或绑定其他登录方式"
	// ErrNotAdded is a phone number or email not added as a factor.
	ErrNotAdded identity.Invalid = "没有添加这种验证方式"
	// ErrLastFactor is removing the phone number or email that is all
	// 两步验证 has besides the recovery codes.
	ErrLastFactor identity.Invalid = "这是你唯一的两步验证方式,请先添加其他方式或关闭两步验证"
	// ErrLastTOTP is removing the TOTP that is all 两步验证 has besides
	// the recovery codes.
	ErrLastTOTP identity.Invalid = "验证器是你唯一的两步验证方式,请先添加其他方式或关闭两步验证"
	// ErrNoTOTP is removing a TOTP the User has not added (or not confirmed).
	ErrNoTOTP       identity.Invalid = "没有验证器"
	ErrCode                          = identity.ErrWrongTOTP
	ErrRecoveryCode                  = identity.ErrWrongRecoveryCode
)

// recoveryCodes is how many 恢复码 a set has.
const recoveryCodes = 10

// SecondStepTries is how many wrong second-step codes (a TOTP code, a 恢复码
// or a code-factor code) end one login.
const SecondStepTries = 5

// AMR values the second-factor step composes (RFC 8176).
const (
	AMRMFA             = "mfa"
	AMRPassword        = "pwd"
	AMROneTimePassword = "otp"
)

// AMRCode is amr after a code typed for 第二步验证 proved it as second (otp
// for a TOTP code, a 恢复码 or an email code; sms for an SMS code): the first
// factor, second unless already there, mfa.
func AMRCode(amr []string, second string) []string {
	if !slices.Contains(amr, second) {
		amr = append(slices.Clone(amr), second)
	}
	return append(amr, AMRMFA)
}

// AMRPasskey is amr after a Passkey proved the User: the first factor, the
// key (hwk, or swk when synced), mfa. Signing in with a Passkey passes nil as
// amr; passing 两步验证 with one passes the first factor's.
func AMRPasskey(amr []string, synced bool) []string {
	key := string(goidc.AMRHardwareSecuredKey)
	if synced { // synced through a password manager: software
		key = string(goidc.AMRSoftwareSecuredKey)
	}
	return append(slices.Clone(amr), key, AMRMFA)
}

// AMRFirstPassword is the amr of a login that passed the password first
// factor: ["pwd"].
func AMRFirstPassword() []string { return []string{AMRPassword} }

// AMRFirstCode is the amr of a first-factor login by a code to an Identifier
// of kind: ["sms"] or ["otp"].
func AMRFirstCode(kind string) []string { return []string{CodeFactor(kind).AMR()} }

// CountWrong counts one wrong second-step code toward a login's failures and
// reports whether that was the last of SecondStepTries.
func CountWrong(failures *int) bool {
	*failures = *failures + 1
	return *failures >= SecondStepTries
}

// Wrong reports whether err is a wrong second-step code: a TOTP code, a
// 恢复码 or a code sent by a code factor. Those count toward the login's tries.
func Wrong(err error) bool {
	return errors.Is(err, ErrCode) || errors.Is(err, ErrRecoveryCode) || errors.Is(err, identity.ErrWrongCode)
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type Store struct {
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	keyring *crypt.Keyring
}

func New(pool *pgxpool.Pool, keyring *crypt.Keyring) *Store {
	return &Store{pool: pool, q: sqlc.New(pool), keyring: keyring}
}

// On reports whether sub has 两步验证 on.
func (s *Store) On(ctx context.Context, sub string) (bool, error) {
	_, err := s.q.TwoFactorOn(ctx, sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Factor is a way through 两步验证 besides a 恢复码.
type Factor string

const (
	FactorTOTP    Factor = "totp"
	FactorPasskey Factor = "passkey"
	// A code to the phone number, or to the email, the User added (ADR 0038).
	FactorSMS   Factor = "sms"
	FactorEmail Factor = "email"
)

// CodeFactor is the factor a code to an Identifier of kind (phone or email)
// is, or "" for another kind.
func CodeFactor(kind string) Factor {
	for f, c := range codeFactors {
		if c.kind == kind {
			return f
		}
	}
	return ""
}

// codeFactors pairs each code factor with the kind of Identifier it sends to
// and the amr a code to it proves (RFC 8176).
var codeFactors = map[Factor]struct{ kind, amr string }{
	FactorSMS:   {"phone", "sms"},
	FactorEmail: {"email", "otp"},
}

// Kind is the kind of Identifier a code factor sends to, or "".
func (f Factor) Kind() string { return codeFactors[f].kind }

// AMR is how a code by a code factor proves the User: "sms" by the phone
// number, "otp" by the email; "" for another factor.
func (f Factor) AMR() string { return codeFactors[f].amr }

// Factors is what a User has to pass 两步验证 with besides a 恢复码: the one
// place that weighs them (ADR 0037, 0038), mapped from SecondFactorsOf.
type Factors struct {
	// On: 两步验证 is on. TOTP: a confirmed one.
	On, TOTP bool
	// Passkeys: how many the User has; PasskeyLogin: the instance offers
	// Passkey login.
	Passkeys     int64
	PasskeyLogin bool
	// SMS, Email: the User added their phone number, their email, as a
	// second factor; SMSChannel, EmailChannel: its Channel is configured.
	SMS, Email               bool
	SMSChannel, EmailChannel bool
	// Admin: the User holds a Management API Role; AdminsNeedTwoFactor: the
	// instance's 管理员必须启用两步验证或 Passkey setting.
	Admin, AdminsNeedTwoFactor bool
}

// Added reports whether g is added to the User.
func (f Factors) Added(g Factor) bool {
	switch g {
	case FactorTOTP:
		return f.TOTP
	case FactorPasskey:
		return f.Passkeys > 0
	case FactorSMS:
		return f.SMS
	case FactorEmail:
		return f.Email
	}
	return false
}

// Usable is what 两步验证 takes now, in this order: the TOTP, a Passkey
// while the instance offers Passkey login, a code to the phone number, to
// the email while its Channel is configured. A 恢复码 goes wherever a TOTP
// code does. Empty while 两步验证 is on: no factor is left, which removing
// one must not lead to.
func (f Factors) Usable() []Factor {
	var u []Factor
	for _, c := range []struct {
		ok bool
		f  Factor
	}{{f.TOTP, FactorTOTP}, {f.Passkeys > 0 && f.PasskeyLogin, FactorPasskey}, {f.SMS && f.SMSChannel, FactorSMS}, {f.Email && f.EmailChannel, FactorEmail}} {
		if c.ok {
			u = append(u, c.f)
		}
	}
	return u
}

// UsableFactor reports whether g is usable now.
func (f Factors) UsableFactor(g Factor) bool { return slices.Contains(f.Usable(), g) }

// Last is whether removing g would leave 两步验证 on with no usable factor:
// g is the only one. A Passkey is counted: removing one of two leaves the
// other. A factor not usable now (its Channel gone, Passkey login off) is
// never Last: removing it leaves Usable as it was. Weigh it before the
// removal, in the same SERIALIZABLE transaction.
func (f Factors) Last(g Factor) bool {
	if !f.On {
		return false
	}
	u := f.Usable()
	if len(u) != 1 || u[0] != g {
		return false
	}
	if g == FactorPasskey {
		return f.Passkeys == 1
	}
	return true
}

// RemovalBlocked is why removing g is refused (409), or nil when it is
// allowed: ErrLastTOTP for a TOTP, ErrLastFactor for the others, when g is
// 两步验证's Last.
func (f Factors) RemovalBlocked(g Factor) error {
	if !f.Last(g) {
		return nil
	}
	if g == FactorTOTP {
		return ErrLastTOTP
	}
	return ErrLastFactor
}

// AdminKeeps reports whether removing g would leave an admin who must
// satisfy 管理员必须启用两步验证或 Passkey without a Passkey to satisfy it.
func (f Factors) AdminKeeps(g Factor) bool {
	return g == FactorPasskey && f.Admin && f.AdminsNeedTwoFactor && f.PasskeyLogin && !f.On && f.Passkeys == 1
}

// AdminKeepsTwoFactor reports whether turning 两步验证 off is refused because
// the User is an admin subject to 管理员必须启用两步验证或 Passkey with no
// Passkey to satisfy it.
func (f Factors) AdminKeepsTwoFactor() bool {
	return f.Admin && f.AdminsNeedTwoFactor && !(f.PasskeyLogin && f.Passkeys > 0)
}

// Satisfied is 两步验证或 Passkey: what 管理员必须启用两步验证或 Passkey asks of
// an admin. 两步验证 on always counts, a Passkey only while the instance
// offers Passkey login.
func (f Factors) Satisfied() bool {
	return f.On || f.PasskeyLogin && f.Passkeys > 0
}

// SecondStep is what the second step of a login whose first factor is amr
// offers: Usable, less a code over the first factor's channel, which would
// prove the same factor twice (ADR 0038).
func (f Factors) SecondStep(amr []string) []Factor {
	return slices.DeleteFunc(f.Usable(), func(u Factor) bool {
		return u.AMR() != "" && slices.Contains(amr, u.AMR())
	})
}

// Excluded is whether SecondStep offers no verification factor: only a 恢复码
// is left, and the User is told to sign in another way (ADR 0037, 0038).
func (f Factors) Excluded(amr []string) bool {
	return len(f.SecondStep(amr)) == 0
}

// SecondFactors reads sub's Factors.
func (s *Store) SecondFactors(ctx context.Context, sub string) (Factors, error) {
	return SecondFactors(ctx, s.q, sub)
}

// SecondFactors reads sub's Factors with q, a transaction's for a check that
// must hold against concurrent changes (run it SERIALIZABLE).
func SecondFactors(ctx context.Context, q *sqlc.Queries, sub string) (Factors, error) {
	r, err := q.SecondFactorsOf(ctx, sub)
	return Factors{
		On: r.TwoFactor, TOTP: r.Totp, Passkeys: r.Passkeys, PasskeyLogin: r.PasskeyLogin,
		SMS: r.Sms, Email: r.Email, SMSChannel: r.SmsChannel, EmailChannel: r.EmailChannel,
		Admin: r.Admin, AdminsNeedTwoFactor: r.AdminsNeedTwoFactor,
	}, err
}

// CodeTo is the phone number or email that f, a code factor, sends sub's
// code to; ErrNotAdded when sub has not added it.
func (s *Store) CodeTo(ctx context.Context, sub string, f Factor) (string, error) {
	v, err := s.q.SecondFactorIdentifier(ctx, sqlc.SecondFactorIdentifierParams{UserID: sub, Kind: f.Kind()})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotAdded
	}
	return v, err
}

// OfferedCodeTo is CodeTo while the second step of a login whose first
// factor is amr offers f (SecondStep; with no amr, as at reauthentication,
// Usable), else refused (ADR 0038).
func (s *Store) OfferedCodeTo(ctx context.Context, sub string, amr []string, f Factor, refused error) (string, error) {
	fs, err := s.SecondFactors(ctx, sub)
	if err != nil {
		return "", err
	}
	if f.Kind() == "" || !slices.Contains(fs.SecondStep(amr), f) {
		return "", refused
	}
	return s.CodeTo(ctx, sub, f)
}

// CodeStore is otp.Service as the second step uses it: sending a code to a
// phone number or email and checking one.
type CodeStore interface {
	Send(ctx context.Context, kind, value, ip string) error
	Check(ctx context.Context, value, code string) error
}

// PasskeySignIn is what a Passkey assertion proves: the User and whether the
// key is synced (backup eligible), which the amr names hwk or swk by.
// passkey.SignIn is an alias, so *passkey.Store satisfies PasskeyStore.
type PasskeySignIn struct {
	Sub            string
	BackupEligible bool
}

// PasskeyStore is passkey.Store as the second step uses it.
type PasskeyStore interface {
	SecondFactorOptions(ctx context.Context, sub string) (options json.RawMessage, challenge string, err error)
	SecondFactor(ctx context.Context, sub, challenge string, response []byte) (PasskeySignIn, error)
	ReauthOptions(ctx context.Context, sub, session string) (json.RawMessage, error)
	Reauth(ctx context.Context, sub, session string, response []byte) (PasskeySignIn, error)
}

// AttemptStore is identity.Store as the second step uses it: SecondFactor
// enforces the IP and 2fa:<sub> lockouts and audits login.failed.
type AttemptStore interface {
	SecondFactor(ctx context.Context, a identity.Attempt, sub, method string, check func() error) error
}

// Step is the shared 第二步验证 step used by the hosted login page, the direct
// auth API and the account center's reauthentication. It is the one place
// that lists the factors a login offers, sends code-factor codes, begins and
// verifies Passkey assertions, checks TOTP codes, 恢复码 and code-factor
// codes through identity's lockouts (2fa:<sub>) and auditing, counts wrong
// codes, and composes the amr. Callers only adapt their input (form, JSON,
// reauth body), keep any pending state, and render; they call:
//
//	Offered(ctx, sub, amr)                              - factors offered
//	SendCode(ctx, sub, amr, f, ip, refused)             - send a code by f
//	BeginPasskey(ctx, sub)                              - options + challenge
//	VerifyPasskey(ctx, sub, amr, challenge, response)   - Passkey second step
//	BeginReauthPasskey(ctx, sub, session)               - reauth options
//	VerifyReauthPasskey(ctx, sub, session, response)    - reauth Passkey
//	VerifyTOTP(ctx, a, sub, amr, totp, recovery)        - TOTP or 恢复码
//	VerifyCode(ctx, a, sub, amr, f, code, refused)      - code-factor code
//
// amr is the first factor's amr (nil at reauthentication); the verify
// methods return the amr including the second factor. Build it with NewStep
// from twofactor.Store, identity.Store, otp.Service and passkey.Store.
type Step struct {
	factors *Store
	ids     AttemptStore
	codes   CodeStore
	keys    PasskeyStore
}

// NewStep builds the shared second-factor step from its dependencies.
func NewStep(factors *Store, ids AttemptStore, codes CodeStore, keys PasskeyStore) *Step {
	return &Step{factors: factors, ids: ids, codes: codes, keys: keys}
}

// CodeTarget is a code factor the second step offers, with where a code goes
// as the page shows it (masked).
type CodeTarget struct {
	Factor Factor
	To     string
}

// Offered is what the second step of a login can be passed with.
type Offered struct {
	// Factors are the factors this step offers, in SecondStep order.
	Factors []Factor
	// Codes are the code factors among them, with masked destinations.
	Codes []CodeTarget
	// HasTOTP: a TOTP is among Factors.
	HasTOTP bool
	// Excluded: no verification factor is offered (none usable, or all were
	// the first factor's own channel), so only a 恢复码 goes on.
	Excluded bool
}

// Offered reads sub's factors for the second step of a login whose first
// factor proved amr (nil at reauthentication: every usable factor): the
// factors offered (Factors.SecondStep), each code factor with its masked
// destination, whether a TOTP is offered, and whether none is left.
func (t *Step) Offered(ctx context.Context, sub string, amr []string) (Offered, error) {
	f, err := t.factors.SecondFactors(ctx, sub)
	if err != nil {
		return Offered{}, err
	}
	offered := f.SecondStep(amr)
	out := Offered{Factors: offered, HasTOTP: slices.Contains(offered, FactorTOTP), Excluded: len(offered) == 0}
	for _, x := range offered {
		if x.Kind() == "" {
			continue
		}
		to, err := t.factors.CodeTo(ctx, sub, x)
		if err != nil {
			return Offered{}, err
		}
		out.Codes = append(out.Codes, CodeTarget{Factor: x, To: identity.Mask(x.Kind(), to)})
	}
	return out, nil
}

// SendCode sends sub the second step's code by f, from ip: only when asked,
// within the send limits login codes count toward too. refused is returned
// when f is not offered for this step (not added, its Channel gone, or the
// first factor's own channel).
func (t *Step) SendCode(ctx context.Context, sub string, amr []string, f Factor, ip string, refused error) error {
	to, err := t.factors.OfferedCodeTo(ctx, sub, amr, f, refused)
	if err != nil {
		return err
	}
	return t.codes.Send(ctx, f.Kind(), to, ip)
}

// VerifyTOTP checks a TOTP code, or a 恢复码 when recoveryCode is non-empty,
// for sub as one attempt of the second step whose first factor proved amr. It
// runs through identity.SecondFactor: the IP and 2fa:<sub> lockouts apply, a
// wrong code counts and is audited as login.failed with method totp or
// recovery_code, and a 恢复码 is consumed. On success it returns amr with otp
// and mfa. ErrOff means 两步验证 was turned off meanwhile.
func (t *Step) VerifyTOTP(ctx context.Context, a identity.Attempt, sub string, amr []string, totp, recoveryCode string) ([]string, error) {
	err := t.ids.SecondFactor(ctx, a, sub, CheckMethod(recoveryCode), func() error {
		return t.factors.Check(ctx, sub, totp, recoveryCode)
	})
	if err != nil {
		return nil, err
	}
	return AMRCode(amr, AMROneTimePassword), nil
}

// VerifyCode checks code, sent to sub by the code factor f, as one attempt of
// the second step of a login whose first factor proved amr. f must be offered
// for this step, else refused is returned. It runs through
// identity.SecondFactor with method code: the IP and 2fa:<sub> lockouts
// apply, a wrong code counts and is audited as login.failed. On success it
// returns amr with f's amr (sms or otp) and mfa.
func (t *Step) VerifyCode(ctx context.Context, a identity.Attempt, sub string, amr []string, f Factor, code string, refused error) ([]string, error) {
	to, err := t.factors.OfferedCodeTo(ctx, sub, amr, f, refused)
	if err != nil {
		return nil, err
	}
	if err := t.ids.SecondFactor(ctx, a, sub, "code", func() error { return t.codes.Check(ctx, to, code) }); err != nil {
		return nil, err
	}
	return AMRCode(amr, f.AMR()), nil
}

// BeginPasskey begins a Passkey assertion for sub to pass 第二步验证 with: the
// options for the browser or App and the challenge for the caller to keep
// until VerifyPasskey. ErrNoPasskeys and ErrOff are passkey.Store's.
func (t *Step) BeginPasskey(ctx context.Context, sub string) (json.RawMessage, string, error) {
	return t.keys.SecondFactorOptions(ctx, sub)
}

// VerifyPasskey checks response against challenge, a 第二步验证 assertion by
// sub, and returns amr with the Passkey's key and mfa. A refused assertion
// counts toward neither the login nor 2fa:<sub>.
func (t *Step) VerifyPasskey(ctx context.Context, sub string, amr []string, challenge string, response []byte) ([]string, error) {
	in, err := t.keys.SecondFactor(ctx, sub, challenge, response)
	if err != nil {
		return nil, err
	}
	return AMRPasskey(amr, in.BackupEligible), nil
}

// BeginReauthPasskey begins a Passkey assertion for sub to reauthenticate
// session (the account center): the options only; passkey.Store keeps the
// challenge for the Session.
func (t *Step) BeginReauthPasskey(ctx context.Context, sub, session string) (json.RawMessage, error) {
	return t.keys.ReauthOptions(ctx, sub, session)
}

// VerifyReauthPasskey checks response, reauthenticating session with sub's
// Passkey, and returns amr [key, mfa].
func (t *Step) VerifyReauthPasskey(ctx context.Context, sub, session string, response []byte) ([]string, error) {
	in, err := t.keys.Reauth(ctx, sub, session, response)
	if err != nil {
		return nil, err
	}
	return AMRPasskey(nil, in.BackupEligible), nil
}

// AddCode adds sub's phone number or email (kind) as a second factor,
// audited as sms.added or email.added; adding it again does nothing.
// identity.ErrNotBound without one; ErrOnlyWayIn when it is their only way
// to sign in, checked only now (ADR 0038).
func (s *Store) AddCode(ctx context.Context, sub, kind string) error {
	return db.Serializable(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		p, err := q.LoginPaths(ctx, sub)
		if err != nil {
			return err
		}
		if CodeFactor(kind) == "" || !slices.Contains(p.Identifiers, kind) {
			return identity.ErrNotBound
		}
		other := slices.ContainsFunc(p.Identifiers, func(k string) bool { return k != kind && CodeFactor(k) != "" })
		if !other && !p.PasswordCounts && !p.HasExternalIdentity {
			return ErrOnlyWayIn
		}
		if n, err := q.SetIdentifierSecondFactor(ctx, sqlc.SetIdentifierSecondFactorParams{UserID: sub, Kind: kind, Added: true}); err != nil || n == 0 {
			return err
		}
		return writeAudit(ctx, q, string(CodeFactor(kind))+".added", sub, audit.User(sub))
	})
}

// RemoveCode removes sub's phone number or email (kind) as a second factor,
// audited as sms.removed or email.removed: ErrNotAdded when it is not one,
// ErrLastFactor when it is 两步验证's Last.
func (s *Store) RemoveCode(ctx context.Context, sub, kind string) error {
	return db.Serializable(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := factorUnbound(ctx, q, sub, kind, audit.User(sub)); err != nil {
			return err
		}
		if n, err := q.SetIdentifierSecondFactor(ctx, sqlc.SetIdentifierSecondFactorParams{UserID: sub, Kind: kind, Added: false}); err != nil || n == 0 {
			return cmp.Or(err, error(ErrNotAdded))
		}
		return nil
	})
}

// IdentifierRemovalHook is identity's domain hook for unbinding sub's
// Identifier of kind as a second factor: in identity's SERIALIZABLE
// transaction it refuses with ErrLastFactor when kind's factor is 两步验证's
// Last, else audits its removal as sms.removed or email.removed, done by by.
// A kind that is not a second factor is left alone (ADR 0038).
func (s *Store) IdentifierRemovalHook(sub, kind string, by audit.Actor) identity.IdentifierHook {
	return func(ctx context.Context, tx identity.Tx) error {
		return factorUnbound(ctx, sqlc.New(tx), sub, kind, by)
	}
}

func factorUnbound(ctx context.Context, q *sqlc.Queries, sub, kind string, by audit.Actor) error {
	g := CodeFactor(kind)
	if g == "" {
		return nil
	}
	f, err := SecondFactors(ctx, q, sub)
	if err != nil || !f.Added(g) {
		return err
	}
	if err := f.RemovalBlocked(g); err != nil {
		return err
	}
	return writeAudit(ctx, q, string(g)+".removed", sub, by)
}

// confirmedTOTP is sub's TOTP, and whether it is there and confirmed.
func confirmedTOTP(ctx context.Context, q *sqlc.Queries, sub string) (sqlc.TOTPRow, bool, error) {
	t, err := q.TOTP(ctx, sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, false, nil
	}
	return t, err == nil && t.ConfirmedAt.Valid, err
}

func aad(sub string) []byte { return []byte("totp:" + sub) }

// URI is the otpauth:// URI an authenticator scans: its entry reads
// "issuer:account".
func URI(issuer, account, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" +
		url.Values{"secret": {secret}, "issuer": {issuer}}.Encode()
}

// Begin gives the User a new 160-bit TOTP secret, in Base32, to add to an
// authenticator; it replaces one not yet confirmed, and is refused while one
// is confirmed. The TOTP counts only after Confirm.
func (s *Store) Begin(ctx context.Context, sub string) (string, error) {
	secret := make([]byte, 20)
	_, _ = rand.Read(secret)
	sealed, err := s.keyring.Seal(secret, aad(sub))
	if err != nil {
		return "", err
	}
	n, err := s.q.BeginTOTP(ctx, sqlc.BeginTOTPParams{UserID: sub, Secret: sealed})
	if err == nil && n == 0 {
		err = ErrOn
	}
	return b32.EncodeToString(secret), err
}

// Enable turns 两步验证 on without a TOTP, returning the User's 恢复码: the
// only time anyone sees them. ErrNoFactor unless the User has a factor that
// counts: a Passkey while the instance offers Passkey login (ADR 0037), or
// a phone number or email they added (ADR 0038).
func (s *Store) Enable(ctx context.Context, sub string) ([]string, error) {
	var codes []string
	// SERIALIZABLE: the last factor going meanwhile is refused here or
	// there (passkey.Remove, RemoveCode), not both let through.
	err := db.Serializable(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if f, err := SecondFactors(ctx, q, sub); err != nil || len(f.Usable()) == 0 {
			return cmp.Or(err, error(ErrNoFactor))
		}
		if n, err := q.EnableTwoFactor(ctx, sub); err != nil || n == 0 {
			return cmp.Or(err, error(ErrOn))
		}
		var err error
		if codes, err = s.newRecoveryCodes(ctx, q, sub); err != nil {
			return err
		}
		return writeAudit(ctx, q, "mfa.enabled", sub, audit.User(sub))
	})
	return codes, err
}

// RemoveTOTP removes the User's TOTP, leaving 两步验证 on by their others:
// ErrLastTOTP when it is 两步验证's Last, ErrNoTOTP without a TOTP.
func (s *Store) RemoveTOTP(ctx context.Context, sub string) error {
	return db.Serializable(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		f, err := SecondFactors(ctx, q, sub)
		if err != nil {
			return err
		}
		if err := f.RemovalBlocked(FactorTOTP); err != nil {
			return err
		}
		if n, err := q.DeleteConfirmedTOTP(ctx, sub); err != nil || n == 0 {
			return cmp.Or(err, error(ErrNoTOTP))
		}
		return writeAudit(ctx, q, "totp.removed", sub, audit.User(sub))
	})
}

// Confirm confirms the TOTP just begun with a code from it. With 两步验证
// off it turns it on, returning the User's 恢复码: the only time anyone sees
// them. With it on by a Passkey, the TOTP joins it and the 恢复码 stay.
func (s *Store) Confirm(ctx context.Context, sub, code string) ([]string, error) {
	var codes []string
	err := db.Retry(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		t, err := q.TOTP(ctx, sub)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotBegun
		} else if err != nil {
			return err
		}
		if t.ConfirmedAt.Valid {
			return ErrOn
		}
		step, err := s.match(sub, t.Secret, t.LastStep, code)
		if err != nil {
			return err
		}
		if n, err := q.ConfirmTOTP(ctx, sqlc.ConfirmTOTPParams{UserID: sub, Step: step, Secret: t.Secret}); err != nil {
			return err
		} else if n == 0 {
			return db.ErrConflict // read again: on now, or begun again
		}
		if n, err := q.EnableTwoFactor(ctx, sub); err != nil {
			return err
		} else if n == 0 {
			return writeAudit(ctx, q, "totp.added", sub, audit.User(sub))
		}
		if codes, err = s.newRecoveryCodes(ctx, q, sub); err != nil {
			return err
		}
		return writeAudit(ctx, q, "mfa.enabled", sub, audit.User(sub))
	})
	return codes, err
}

// Disable turns 两步验证 off, deleting the TOTP and every 恢复码 and ending
// its lockout (ADR 0036); audited as event done by by. The Passkeys, phone
// number and email added stay, as they do when the User turns it off.
func (s *Store) Disable(ctx context.Context, sub, event string, by audit.Actor) error {
	return s.disable(ctx, sub, event, by, false)
}

// Reset is an admin's Disable, audited as mfa.reset, that also removes the
// phone number and email as factors (ADR 0038); the Passkeys stay.
func (s *Store) Reset(ctx context.Context, sub string, by audit.Actor) error {
	return s.disable(ctx, sub, "mfa.reset", by, true)
}

func (s *Store) disable(ctx context.Context, sub, event string, by audit.Actor, codes bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if n, err := q.DisableTwoFactor(ctx, sub); err != nil {
			return err
		} else if n == 0 {
			return notOn(ctx, q, sub)
		}
		if err := q.DeleteTOTP(ctx, sub); err != nil {
			return err
		}
		if err := q.DeleteRecoveryCodes(ctx, sub); err != nil {
			return err
		}
		if codes {
			if err := q.ClearCodeFactors(ctx, sub); err != nil {
				return err
			}
		}
		if err := q.ClearLockout(ctx, identity.TwoFactorLockKey(sub)); err != nil {
			return err
		}
		return writeAudit(ctx, q, event, sub, by)
	})
}

// RegenerateRecoveryCodes replaces the User's 恢复码 with a new set.
func (s *Store) RegenerateRecoveryCodes(ctx context.Context, sub string) ([]string, error) {
	var codes []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if n, err := q.KeepTwoFactorOn(ctx, sub); err != nil {
			return err
		} else if n == 0 {
			return notOn(ctx, q, sub)
		}
		var err error
		if codes, err = s.newRecoveryCodes(ctx, q, sub); err != nil {
			return err
		}
		return writeAudit(ctx, q, "recovery_codes.regenerated", sub, audit.User(sub))
	})
	return codes, err
}

// notOn is why sub's 两步验证 is not on: never begun, or begun but not
// confirmed.
func notOn(ctx context.Context, q *sqlc.Queries, sub string) error {
	if _, err := q.TOTP(ctx, sub); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotBegun
	} else if err != nil {
		return err
	}
	return ErrOff
}

// Check takes sub's 恢复码 when one is given, else the TOTP code. Run it in
// identity's SecondFactor, which locks out and audits.
func (s *Store) Check(ctx context.Context, sub, totp, recoveryCode string) error {
	if recoveryCode != "" {
		return s.UseRecoveryCode(ctx, sub, recoveryCode)
	}
	return s.CheckTOTP(ctx, sub, totp)
}

// CheckMethod is the method identity's SecondFactor audits a Check by.
func CheckMethod(recoveryCode string) string {
	if recoveryCode != "" {
		return "recovery_code"
	}
	return "totp"
}

// CheckTOTP accepts a code from the User's confirmed TOTP; each code works
// once. Without one: ErrOff while 两步验证 is off, else a wrong code, so a
// User whose 两步验证 has only a Passkey is not let past it by any code.
func (s *Store) CheckTOTP(ctx context.Context, sub, code string) error {
	t, has, err := confirmedTOTP(ctx, s.q, sub)
	if err != nil {
		return err
	} else if !has {
		if on, err := s.On(ctx, sub); err != nil || on {
			return cmp.Or(err, error(ErrCode))
		}
		return ErrOff
	}
	step, err := s.match(sub, t.Secret, t.LastStep, code)
	if err != nil {
		return err
	}
	// Two requests with the same code: only one moves last_step.
	if n, err := s.q.AcceptTOTPStep(ctx, sqlc.AcceptTOTPStepParams{UserID: sub, Step: step}); err != nil || n == 0 {
		return cmp.Or(err, error(ErrCode))
	}
	return nil
}

// UseRecoveryCode uses up one of the User's 恢复码, typed in any case with or
// without the dash, while 两步验证 is on; audited as recovery_code.used.
func (s *Store) UseRecoveryCode(ctx context.Context, sub, code string) error {
	macs, err := s.q.UnusedRecoveryCodes(ctx, sub)
	if err != nil {
		return err
	}
	norm := []byte(NormalizeRecoveryCode(code))
	for _, mac := range macs {
		if s.keyring.MACEqual(mac, norm) {
			n, err := s.q.UseRecoveryCode(ctx, sqlc.UseRecoveryCodeParams{UserID: sub, Mac: mac})
			if err != nil || n == 0 { // used a moment ago by a concurrent request
				return cmp.Or(err, error(ErrRecoveryCode))
			}
			return nil
		}
	}
	return ErrRecoveryCode
}

// NormalizeRecoveryCode is a 恢复码 as kept: lowercase, no dash or spaces.
func NormalizeRecoveryCode(code string) string {
	return strings.NewReplacer("-", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(code)))
}

// match returns the time step code is for: within one step of now, after
// last.
func (s *Store) match(sub string, sealed []byte, last int64, code string) (int64, error) {
	secret, err := s.keyring.Open(sealed, aad(sub))
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix() / 30
	for step := now - 1; step <= now+1; step++ {
		if step > last && hmac.Equal([]byte(totp(secret, step)), []byte(strings.TrimSpace(code))) {
			return step, nil
		}
	}
	return 0, ErrCode
}

// totp is the RFC 6238 code for a time step.
func totp(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

// newRecoveryCodes replaces the User's 恢复码 with a new set, xxxx-xxxx in
// lowercase Base32 (40 bits each).
func (s *Store) newRecoveryCodes(ctx context.Context, q *sqlc.Queries, sub string) ([]string, error) {
	codes := make([]string, recoveryCodes)
	macs := make([][]byte, recoveryCodes)
	for i := range codes {
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		c := strings.ToLower(b32.EncodeToString(b))
		codes[i], macs[i] = c[:4]+"-"+c[4:], s.keyring.MAC([]byte(c))
	}
	if err := q.DeleteRecoveryCodes(ctx, sub); err != nil {
		return nil, err
	}
	return codes, q.AddRecoveryCodes(ctx, sqlc.AddRecoveryCodesParams{UserID: sub, Macs: macs})
}

func writeAudit(ctx context.Context, q *sqlc.Queries, event, sub string, by audit.Actor) error {
	detail := by.Detail(nil)
	return q.Audit(ctx, sqlc.AuditParams{Event: event, Sub: pgtype.Text{String: sub, Valid: true}, Detail: detail})
}
