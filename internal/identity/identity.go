// Package identity owns Users, their Identifiers and Credentials, and the
// first-start bootstrap that creates the first owner.
package identity

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// ManagementAPI is the built-in API whose Roles make a User an admin.
const ManagementAPI = "urn:polaris:management-api"

// User statuses (ADR 0016). 待激活 is pending and not disabled; disabled wins.
const (
	StatusActive  = "active"
	StatusPending = "pending"
)

// ConsoleClientID is the built-in Application the admin console signs in as.
const ConsoleClientID = "polaris-console"

// AccountClientID is the built-in Application the account center signs in as.
const AccountClientID = "polaris-account"

// AccountAPI is the built-in API the account center calls, where a User
// manages their own account.
const AccountAPI = "urn:polaris:account-api"

// Invalid is an error safe to show the person who caused it.
type Invalid string

func (e Invalid) Error() string { return string(e) }

const (
	ErrSetupToken       Invalid = "setup token 无效"
	ErrSetupClosed      Invalid = "引导已完成"
	ErrUsername         Invalid = "用户名须为 3–32 位字母、数字或 . _ -"
	ErrPasswordTooShort Invalid = "密码至少 8 位"
	ErrBadCredentials   Invalid = "用户名或密码错误"
	ErrDisabled         Invalid = "账号已禁用，无法登录"
	// ErrRegistrationClosed: 开放注册 is off and no User holds the
	// Identifier or External Identity (ADR 0021).
	ErrRegistrationClosed Invalid = "本实例未开放注册"
)

type Store struct {
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	keyring *crypt.Keyring
}

func New(pool *pgxpool.Pool, keyring *crypt.Keyring) *Store {
	return &Store{pool: pool, q: sqlc.New(pool), keyring: keyring}
}

var setupAAD = []byte("setup_token")

// SetupToken returns the one-time token that opens the setup page, creating
// it on first call; "" once the first owner exists.
//
// Replicas starting together may each make one; only the first is stored,
// and the others read it back when they try again.
func (s *Store) SetupToken(ctx context.Context) (string, error) {
	var token string
	err := db.Retry(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		setup, err := q.Setup(ctx)
		if err != nil || setup.SetupDone {
			token = ""
			return err
		}
		if setup.SetupToken != nil {
			plain, err := s.keyring.Open(setup.SetupToken, setupAAD)
			token = string(plain)
			return err
		}
		token = rand.Text()
		sealed, err := s.keyring.Seal([]byte(token), setupAAD)
		if err != nil {
			return err
		}
		if n, err := q.SetSetupToken(ctx, sealed); err != nil {
			return err
		} else if n == 0 {
			return db.ErrConflict
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Bootstrap creates the first owner with a username and password, then closes
// the setup page for good. It returns the new User's sub.
func (s *Store) Bootstrap(ctx context.Context, token, username, password string) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	q := s.q.WithTx(tx)
	setup, err := q.Setup(ctx)
	if err != nil {
		return "", err
	}
	if setup.SetupDone {
		return "", ErrSetupClosed
	}
	want, err := s.keyring.Open(setup.SetupToken, setupAAD)
	if err != nil || subtle.ConstantTimeCompare(want, []byte(token)) != 1 {
		return "", ErrSetupToken
	}
	if username, err = CheckUsername(username); err != nil {
		return "", err
	}
	if utf8.RuneCountInString(password) < 8 {
		return "", ErrPasswordTooShort
	}
	hash, err := hashPassword(password)
	if err != nil {
		return "", err
	}
	// Closing setup first claims it: of two Bootstraps at once, the second
	// finds it closed and rolls back, making no second owner.
	if n, err := q.CloseSetup(ctx); err != nil {
		return "", err
	} else if n == 0 {
		return "", ErrSetupClosed
	}
	sub := rand.Text()
	if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: sub, Status: StatusActive}); err != nil {
		return "", err
	}
	if err := q.AddIdentifier(ctx, sqlc.AddIdentifierParams{UserID: sub, Kind: "username", Value: username, SecondFactor: false}); err != nil {
		return "", err
	}
	if err := q.SetPassword(ctx, sqlc.SetPasswordParams{UserID: sub, Hash: hash}); err != nil {
		return "", err
	}
	if err := q.AssignRole(ctx, sqlc.AssignRoleParams{UserID: sub, Api: ManagementAPI, Role: "owner"}); err != nil {
		return "", err
	}
	return sub, tx.Commit(ctx)
}

// CheckPassword returns the sub of the User with this Identifier (username,
// phone or email) whose password matches, if the password login setting lets
// them in. Five wrong passwords in a row lock the User's password login,
// audited with a. A wrong password, or one tried while locked, still returns
// the sub it was tried on, for LoginFailed.
func (s *Store) CheckPassword(ctx context.Context, a Attempt, identifier, password string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(identifier))
	if _, v, err := ParseIdentifier(identifier); err == nil {
		value = v // a phone number typed without +86
	}
	row, err := s.q.PasswordByIdentifier(ctx, value)
	if err != nil {
		_, _ = verifyPassword(dummyHash, password) // unknown Identifiers take as long as known ones
		return "", ErrBadCredentials
	}
	key := "sub:" + row.UserID
	if locked, err := s.q.LockedOut(ctx, key); err != nil {
		return "", err
	} else if locked {
		return row.UserID, ErrPasswordLocked
	}
	if ok, err := verifyPassword(row.Hash, password); err != nil {
		return "", err
	} else if !ok {
		locked, err := s.failed(ctx, key, passwordTries, passwordWindow, passwordLock, func(until time.Time) sqlc.AuditParams {
			return sqlc.AuditParams{
				Event: "login.password_locked", Sub: pgtype.Text{String: row.UserID, Valid: true}, Detail: a.detail(map[string]any{"until": until}),
			}
		})
		if err != nil {
			return "", err
		} else if locked {
			return row.UserID, ErrPasswordLocked
		}
		return row.UserID, ErrBadCredentials
	}
	if err := s.q.ClearLoginFailures(ctx, key); err != nil {
		return "", err
	}
	if row.Disabled {
		return "", ErrDisabled
	}
	setting, err := s.q.PasswordLogin(ctx)
	if err != nil {
		return "", err
	}
	if setting == "off" {
		return "", ErrBadCredentials
	}
	// An imported bcrypt hash becomes argon2id now that the password is at
	// hand. Only if unchanged: a password set meanwhile is not overwritten.
	if isBcrypt(row.Hash) {
		hash, err := hashPassword(password)
		if err != nil {
			return "", err
		}
		if err := s.q.RehashPassword(ctx, sqlc.RehashPasswordParams{UserID: row.UserID, Old: row.Hash, New: hash}); err != nil {
			return "", err
		}
	}
	return row.UserID, nil
}

var usernameRE = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// CheckUsername normalises a username. With no '@' or '+' it can never read
// as an email or phone number.
func CheckUsername(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !usernameRE.MatchString(s) {
		return "", ErrUsername
	}
	return s, nil
}

const (
	ErrIdentifier      Invalid = "请输入 +86 手机号或邮箱"
	ErrPhone           Invalid = "请输入 +86 手机号"
	ErrIdentifierTaken Invalid = "该手机号或邮箱已被其他用户使用"
)

var (
	phoneRE = regexp.MustCompile(`^(?:\+?86)?(1[3-9]\d{9})$`)
	emailRE = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// Mask is a stored Identifier of kind as shown without giving it away:
// 138****8000, a***@example.com; a username as it is.
func Mask(kind, value string) string {
	switch kind {
	case "phone":
		v := strings.TrimPrefix(value, "+86")
		return v[:3] + "****" + v[len(v)-4:]
	case "email":
		name, domain, _ := strings.Cut(value, "@")
		return name[:1] + "***@" + domain
	}
	return value
}

// ParseIdentifier reads what a person typed as a phone number (+86 only,
// stored E.164) or an email (stored lowercase).
func ParseIdentifier(s string) (kind, value string, err error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "@") {
		s = strings.ToLower(s)
		if !emailRE.MatchString(s) || len(s) > 254 {
			return "", "", ErrIdentifier
		}
		return "email", s, nil
	}
	m := phoneRE.FindStringSubmatch(strings.NewReplacer(" ", "", "-", "").Replace(s))
	if m == nil {
		return "", "", ErrIdentifier
	}
	return "phone", "+86" + m[1], nil
}

// MaySignUp refuses, with ErrRegistrationClosed, a code login to value, a
// normalised phone number or email, that would sign a stranger up while 开放
// 注册 is off. Callers ask before sending the code, so a refusal counts
// against no send limit.
func (s *Store) MaySignUp(ctx context.Context, value string) error {
	ok, err := s.q.MaySignUp(ctx, value)
	if err == nil && !ok {
		return ErrRegistrationClosed
	}
	return err
}

// SignIn returns the User holding a phone number or email that was just
// verified, creating one if nobody does and 开放注册 is on: logging in is
// signing up.
func (s *Store) SignIn(ctx context.Context, kind, value string) (string, error) {
	u, err := s.q.UserByIdentifier(ctx, value)
	if err == nil && u.Disabled {
		return "", ErrDisabled
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return u.UserID, err
	}
	// Sending the code checked this already; this is the backstop for any
	// path that got here without one.
	if open, err := s.q.RegistrationOpen(ctx); err != nil || !open {
		return "", cmp.Or(err, error(ErrRegistrationClosed))
	}
	sub := rand.Text()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: sub, Status: StatusActive}); err != nil {
			return err
		}
		return q.AddIdentifier(ctx, sqlc.AddIdentifierParams{UserID: sub, Kind: kind, Value: value, SecondFactor: false})
	})
	if isUniqueViolation(err) { // signed up a moment ago by a concurrent request
		return s.SignIn(ctx, kind, value)
	}
	return sub, err
}

// AddIdentifier binds a verified phone number or email to sub; never one
// another User holds (ADR 0003). Applications hear of it by webhook.
func (s *Store) AddIdentifier(ctx context.Context, sub, kind, value string) error {
	err := s.q.BindIdentifier(ctx, sqlc.BindIdentifierParams{
		UserID: sub, Kind: kind, Value: value, SecondFactor: false,
		DeliveryID: rand.Text(), DeliveryKind: "webhook", DeliveryAttempts: 0,
		DeliveryPayload: facts.UserUpdated(sub, kind).Payload(),
	})
	if isUniqueViolation(err) {
		return ErrIdentifierTaken
	}
	return err
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// CreatePendingUser makes a User for an admin to hand over (ADR 0016), with
// an Identifier and an initial password of the admin's choosing, in 待激活.
// The Identifier is stored as verified, so it can also receive codes; the
// password is hashed here, never in the caller.
func (s *Store) CreatePendingUser(ctx context.Context, identifier, password string, by audit.Actor) (string, error) {
	if utf8.RuneCountInString(password) < 8 {
		return "", ErrPasswordTooShort
	}
	kind, value, err := ParseCreateIdentifier(identifier)
	if err != nil {
		return "", err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return "", err
	}
	return s.create(ctx, kind, value, true, by, func(q *sqlc.Queries, sub string) error {
		return q.SetPassword(ctx, sqlc.SetPasswordParams{UserID: sub, Hash: hash})
	})
}

// CreateInvitedUser makes a User for an admin to invite (ADR 0016): one email
// Identifier, in 待激活, with no credential at all — the invite link is the
// only way in until they set their own password.
func (s *Store) CreateInvitedUser(ctx context.Context, identifier string, by audit.Actor) (string, error) {
	kind, value, err := ParseCreateIdentifier(identifier)
	if err != nil {
		return "", err
	}
	if kind != "email" {
		return "", ErrInviteNeedsEmail
	}
	// No credential to write: an invited User has nothing to sign in with
	// until the link is accepted.
	return s.create(ctx, kind, value, true, by, func(*sqlc.Queries, string) error { return nil })
}

// ErrUsernameNeedsHash: a username alone is no way in — it takes no codes.
const ErrUsernameNeedsHash Invalid = "只有用户名时须附带密码哈希,否则这个账号没有任何登录途径"

// CreateUser makes a normal User, not 待激活, for a 集成方 importing its
// users (ADR 0033): one Identifier, taken as verified, and optionally
// the password hash they had there, argon2id or bcrypt, which the first
// sign-in with it turns into argon2id.
func (s *Store) CreateUser(ctx context.Context, identifier, hash string, by audit.Actor) (string, error) {
	kind, value, err := ParseCreateIdentifier(identifier)
	if err != nil {
		return "", err
	}
	if hash == "" {
		if kind == "username" {
			return "", ErrUsernameNeedsHash
		}
	} else if err := checkImportedHash(hash); err != nil {
		return "", err
	}
	return s.create(ctx, kind, value, false, by, func(q *sqlc.Queries, sub string) error {
		if hash == "" {
			return nil
		}
		return q.SetPassword(ctx, sqlc.SetPasswordParams{UserID: sub, Hash: hash})
	})
}

// create makes a User with one Identifier, 待激活 if pending, running write
// for the credential and writing user.created in the same transaction: a User
// never outlives a failed Identifier and never exists without its audit.
// Audited as done by by.
func (s *Store) create(ctx context.Context, kind, value string, pending bool, by audit.Actor, write func(*sqlc.Queries, string) error) (string, error) {
	sub := rand.Text()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: sub, Status: StatusActive}); err != nil {
			return err
		}
		if err := q.AddIdentifier(ctx, sqlc.AddIdentifierParams{UserID: sub, Kind: kind, Value: value, SecondFactor: false}); err != nil {
			if isUniqueViolation(err) {
				return ErrIdentifierTaken
			}
			return err
		}
		if err := write(q, sub); err != nil {
			return err
		}
		if pending {
			// CreateUser leaves the User active (it means "signed up"), so this
			// is the step that makes them 待激活.
			if err := q.SetUserPending(ctx, sub); err != nil {
				return err
			}
		}
		return q.Audit(ctx, sqlc.AuditParams{Event: "user.created", Sub: pgtype.Text{String: sub, Valid: true}, Detail: by.Detail(nil)})
	})
	return sub, err
}

// ParseCreateIdentifier reads what an admin typed as an Identifier of any
// kind: a username, which ParseIdentifier would insist be a phone number or
// an email. The two can never disagree about a value's kind — a username
// may hold neither '@' nor '+', so nothing that reads as a phone number or
// an email can also read as one.
func ParseCreateIdentifier(s string) (kind, value string, err error) {
	if kind, value, err := ParseIdentifier(s); err == nil {
		return kind, value, nil
	}
	if value, err := CheckUsername(s); err == nil {
		return "username", value, nil
	}
	return "", "", ErrCreateIdentifier
}

// ErrCreateIdentifier is an Identifier an admin typed that is neither a
// phone number, an email nor a username.
const ErrCreateIdentifier Invalid = "请输入手机号、邮箱或用户名"
