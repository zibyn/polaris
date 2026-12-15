package provider

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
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
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/pluginconfig"
	"github.com/zibyn/polaris/internal/profile"
)

var (
	ErrNotFound = errors.New("no such provider")
	ErrExists   = errors.New("provider id taken")
	// ErrBound: External Identities still use the Provider.
	ErrBound = errors.New("provider has bindings")
	// ErrLogin: the callback matches no login in flight here, or the
	// Provider turned it down.
	ErrLogin = errors.New("provider login failed")
)

// Store keeps the Providers an admin added, and their External Identities,
// in PG.
type Store struct {
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	keyring *crypt.Keyring
	ids     *identity.Store

	mu    sync.Mutex
	cache map[string]built
}

// built is a Provider instance built from one version of its settings.
// createdAt identifies the row itself: deleting and recreating a Provider
// restarts version at 1, but the new row has a new createdAt.
type built struct {
	version   int64
	createdAt time.Time
	provider  Redirect
}

// loginTTL is how long a sign-in at a Provider may take to come back.
const loginTTL = 10 * time.Minute

func NewStore(pool *pgxpool.Pool, keyring *crypt.Keyring, ids *identity.Store) *Store {
	return &Store{pool: pool, q: sqlc.New(pool), keyring: keyring, ids: ids, cache: map[string]built{}}
}

// Settings are a Provider as an admin may read them: secret fields show only
// when they were last set.
type Settings struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	pluginconfig.Settings
	CreatedAt time.Time `json:"createdAt" doc:"The login page lists Providers in this order"`
	Bound     int64     `json:"bound" doc:"Users with an External Identity of it"`
	// The Users who could no longer sign in were it disabled.
	OnlyLoginPath int64 `json:"onlyLoginPath" doc:"Bound Users with no other way to sign in"`
}

// List returns every Provider, oldest first.
func (s *Store) List(ctx context.Context) ([]Settings, error) {
	rows, err := s.q.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := []Settings{}
	for _, r := range rows {
		p := Settings{ID: r.ID, Type: r.Type, Name: r.Name, Enabled: r.Enabled, CreatedAt: r.CreatedAt.Time,
			Bound: r.Bound, OnlyLoginPath: r.OnlyLoginPath}
		if err := p.Load(r.Config, r.Secrets); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Create adds an enabled Provider of type typ, audited as done by by.
func (s *Store) Create(ctx context.Context, id, typ, name string, config map[string]string, by audit.Actor) error {
	t := GetType(typ)
	if t == nil {
		return identity.Invalid("没有这个 Provider 类型:" + typ)
	}
	if !idRE.MatchString(id) {
		return identity.Invalid("Provider ID 须为 1–32 位小写字母、数字或 -,以字母或数字开头")
	}
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		plain, fresh, err := s.check(ctx, q, t, id, name, config, nil)
		if err != nil {
			return err
		}
		err = q.InsertProvider(ctx, sqlc.InsertProviderParams{ID: id, Type: typ, Name: strings.TrimSpace(name), Enabled: true, Config: plain})
		if isCode(err, "23505") {
			return ErrExists
		} else if err != nil {
			return err
		}
		if err := s.putSecrets(ctx, q, id, fresh); err != nil {
			return err
		}
		detail := by.Detail(map[string]string{"id": id, "type": typ})
		return q.Audit(ctx, sqlc.AuditParams{Event: "provider.created", Detail: detail})
	}); err != nil {
		return err
	}
	s.invalidate(id)
	return nil
}

// Update changes a Provider's name and settings, audited as done by by. An
// empty secret field keeps the stored value; an Immutable field must stay as
// it is.
func (s *Store) Update(ctx context.Context, id, name string, config map[string]string, by audit.Actor) error {
	err := db.Retry(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		r, err := q.GetProvider(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		t := GetType(r.Type)
		if t == nil {
			return fmt.Errorf("provider type %q is not in this build", r.Type)
		}
		var old map[string]string
		if err := json.Unmarshal(r.Config, &old); err != nil {
			return err
		}
		plain, fresh, err := s.check(ctx, q, t, id, name, config, old)
		if err != nil {
			return err
		}
		if n, err := q.UpdateProvider(ctx, sqlc.UpdateProviderParams{ID: id, Name: strings.TrimSpace(name), Config: plain, Version: r.Version}); err != nil {
			return err
		} else if n == 0 {
			return db.ErrConflict // saved or deleted since GetProvider
		}
		if err := s.putSecrets(ctx, q, id, fresh); err != nil {
			return err
		}
		detail := by.Detail(map[string]string{"id": id})
		return q.Audit(ctx, sqlc.AuditParams{Event: "provider.updated", Detail: detail})
	})
	if err != nil {
		return err
	}
	s.invalidate(id)
	return nil
}

// check validates name and config against t, returning the plain settings
// as JSON and the secret fields to (re)seal. old is the stored plain config
// of an existing Provider, nil for a new one.
func (s *Store) check(ctx context.Context, q *sqlc.Queries, t *Type, id, name string, config, old map[string]string) ([]byte, map[string]string, error) {
	if name = strings.TrimSpace(name); name == "" || utf8.RuneCountInString(name) > 64 {
		return nil, nil, identity.Invalid("名称须为 1–64 个字")
	}
	stored := map[string]string{}
	if old != nil {
		var err error
		if stored, err = s.secrets(ctx, q, id); err != nil {
			return nil, nil, err
		}
	}
	fields := make([]pluginconfig.Field, len(t.Fields))
	immutable := make(map[string]bool, len(t.Fields))
	for i, f := range t.Fields {
		fields[i] = f.Field
		if f.Immutable {
			immutable[f.Key] = true
		}
	}
	return pluginconfig.Check(fields, config, stored, old,
		pluginconfig.Rules{Immutable: func(key string) bool { return immutable[key] }},
		func(full map[string]string) error {
			_, err := t.New(full)
			return err
		})
}

func (s *Store) putSecrets(ctx context.Context, q *sqlc.Queries, id string, fresh map[string]string) error {
	return pluginconfig.NewSecrets(s.keyring, "provider", id).Write(fresh, func(field string, sealed []byte) error {
		return q.PutProviderSecret(ctx, sqlc.PutProviderSecretParams{Provider: id, Field: field, Value: sealed})
	})
}

// SetEnabled turns a Provider on or off. A disabled one leaves the login
// page, and its External Identities sign nobody in. Audited as done by by.
func (s *Store) SetEnabled(ctx context.Context, id string, enabled bool, by audit.Actor) error {
	n, err := s.q.SetProviderEnabled(ctx, sqlc.SetProviderEnabledParams{ID: id, Enabled: enabled, ByID: by.ID, ByType: by.Type})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	s.invalidate(id)
	return nil
}

// invalidate drops the cached Provider instance of id, so its next build
// starts afresh.
func (s *Store) invalidate(id string) {
	s.mu.Lock()
	delete(s.cache, id)
	s.mu.Unlock()
}

// Delete removes a Provider no External Identity uses, audited as done by by.
func (s *Store) Delete(ctx context.Context, id string, by audit.Actor) error {
	n, err := s.q.DeleteProvider(ctx, sqlc.DeleteProviderParams{ID: id, ByID: by.ID, ByType: by.Type})
	if isCode(err, "23503") {
		return ErrBound
	} else if err == nil && n == 0 {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	s.invalidate(id)
	return nil
}

// Button is an enabled Provider on the login page.
type Button struct{ ID, Type, Name string }

// Buttons lists the enabled Providers, oldest first.
func (s *Store) Buttons(ctx context.Context) ([]Button, error) {
	rows, err := s.q.EnabledProviders(ctx)
	var out []Button
	for _, r := range rows {
		out = append(out, Button{ID: r.ID, Type: r.Type, Name: r.Name})
	}
	return out, err
}

// Begin starts signing in at the enabled Provider id for the OIDC
// authorization authnSession, and returns where to send the browser. binder
// is a secret the browser keeps in a cookie: the login finishes only where
// it is sent back.
func (s *Store) Begin(ctx context.Context, issuer, id, authnSession, binder string) (string, error) {
	to, _, err := s.begin(ctx, issuer, id, func(stateHash []byte, nonce, verifier string) error {
		return s.q.InsertProviderLogin(ctx, sqlc.InsertProviderLoginParams{
			StateHash: stateHash, Provider: id, Nonce: nonce, Verifier: verifier, AuthnSession: authnSession,
			BinderHash: hash(binder), Reauth: false, TtlSecs: int32(loginTTL.Seconds()),
		})
	})
	return to, err
}

// begin keeps a new redirect to the enabled Provider id with save and
// returns where to send the browser, and the Provider it built.
func (s *Store) begin(ctx context.Context, issuer, id string, save func(stateHash []byte, nonce, verifier string) error) (string, Redirect, error) {
	p, err := s.provider(ctx, id)
	if err != nil {
		return "", nil, err
	}
	state, nonce, verifier := rand.Text()+rand.Text(), rand.Text(), rand.Text()+rand.Text()
	if err := save(hash(state), nonce, verifier); err != nil {
		return "", nil, err
	}
	to, err := p.AuthURL(ctx, CallbackURL(issuer, id), state, nonce, verifier)
	return to, p, err
}

// Finished is how a Provider's callback went.
type Finished struct {
	// AuthnSession is the OIDC authorization a login was for, and Sub the
	// User signed in.
	AuthnSession, Sub string
	// Account is set for a redirect from the account center: "bound" or
	// "reauthenticated", even when it failed.
	Account string
}

// Finish takes the Provider's callback parameters for a redirect Begin or
// BeginAccount started, in a browser holding binder (Begin's) and the live
// Session session ("" for none). A login finds its OIDC authorization and
// the User signed in: the one bound to the External Identity, or a new User
// (logging in is signing up); a redirect from the account center finishes
// only in the Session that started it. Each redirect finishes once.
func (s *Store) Finish(ctx context.Context, issuer, id string, params url.Values, binder, session string) (Finished, error) {
	var f Finished
	login, err := s.q.TakeProviderLogin(ctx, sqlc.TakeProviderLoginParams{StateHash: hash(params.Get("state")), Provider: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrLogin
	} else if err != nil {
		return f, err
	}
	if login.SessionID.Valid {
		f.Account = map[bool]string{false: "bound", true: "reauthenticated"}[login.Reauth]
		if session != login.SessionID.String {
			return f, fmt.Errorf("%w: another browser", ErrLogin)
		}
	} else if binder == "" || subtle.ConstantTimeCompare(hash(binder), login.BinderHash) != 1 {
		return f, fmt.Errorf("%w: another browser", ErrLogin)
	}
	p, err := s.provider(ctx, id)
	if err != nil {
		return f, err
	}
	ident, err := p.Callback(ctx, params, CallbackURL(issuer, id), login.Nonce, login.Verifier)
	if err != nil {
		return f, fmt.Errorf("%w: %w", ErrLogin, err)
	}
	if f.Account != "" {
		return f, s.finishAccount(ctx, id, login, ident)
	}
	f.AuthnSession = login.AuthnSession
	f.Sub, err = s.signIn(ctx, id, p, ident)
	return f, err
}

// SignInWithClientToken signs in or up the User an App's client token
// (value) names at the enabled Provider id. ErrNotFound: no such enabled
// Provider of a client token type; ErrLogin: the Provider turned value down.
func (s *Store) SignInWithClientToken(ctx context.Context, id, value string) (string, error) {
	p, err := s.provider(ctx, id)
	if err != nil {
		return "", err
	}
	ct, ok := p.(ClientToken)
	if !ok {
		return "", ErrNotFound
	}
	ident, err := ct.ClientToken(ctx, value)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrLogin, err)
	}
	return s.signIn(ctx, id, p, ident)
}

// ErrIdentifierTaken: the email or phone a Provider brought for a new User
// is another User's. Never merged (ADR 0003): that User binds the Provider
// in the account center.
const ErrIdentifierTaken identity.Invalid = "该手机号或邮箱已有账号，请用原来的方式登录后，在账号中心绑定"

// signIn finds the User bound to ident at Provider id (built as p), or signs
// one up with the email, phone and 用户资料 ident brought.
func (s *Store) signIn(ctx context.Context, id string, p any, ident Identity) (string, error) {
	token, err := s.sealToken(id, ident)
	if err != nil {
		return "", err
	}
	u, err := s.q.UserByExternalIdentity(ctx, sqlc.UserByExternalIdentityParams{Provider: id, Subject: ident.Subject})
	switch {
	case err == nil && u.Disabled:
		return "", identity.ErrDisabled
	case err == nil && token != nil: // keep the newest token, the one sure to be live
		return u.UserID, s.q.SetExternalIdentityToken(ctx, sqlc.SetExternalIdentityTokenParams{Provider: id, Subject: ident.Subject, Token: token})
	case !errors.Is(err, pgx.ErrNoRows):
		return u.UserID, err
	}
	// An External Identity bound to nobody signs a User up only while 开放注册
	// is on (ADR 0021).
	if open, err := s.q.RegistrationOpen(ctx); err != nil || !open {
		return "", cmp.Or(err, error(identity.ErrRegistrationClosed))
	}
	if pr, ok := p.(Profiler); ok {
		if ident, err = pr.Profile(ctx, ident); err != nil {
			return "", fmt.Errorf("%w: %w", ErrLogin, err)
		}
	}
	var avatar []byte
	if ident.Picture != "" {
		if avatar, err = profile.FetchAvatar(ctx, ident.Picture); err != nil {
			slog.Info("provider avatar", "provider", id, "err", err) // the sign-up goes on without it
		}
	}
	sub := rand.Text()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.CreateUser(ctx, sqlc.CreateUserParams{ID: sub, Status: identity.StatusActive}); err != nil {
			return err
		}
		// Before the Identifiers: a concurrent sign-up of the same Identity
		// must fail here, to be retried, not on the email it brought too.
		if err := q.AddExternalIdentity(ctx, sqlc.AddExternalIdentityParams{Provider: id, Subject: ident.Subject, UserID: sub, Token: token}); err != nil {
			return err
		}
		for _, v := range []string{ident.Email, ident.Phone} {
			kind, value, err := identity.ParseIdentifier(v)
			if err != nil {
				continue // none, or one Polaris cannot hold (a phone outside +86)
			}
			if err := q.AddIdentifier(ctx, sqlc.AddIdentifierParams{UserID: sub, Kind: kind, Value: value, SecondFactor: false}); isCode(err, "23505") {
				return ErrIdentifierTaken
			} else if err != nil {
				return err
			}
		}
		return profile.Seed(ctx, q, sub, ident.Name, avatar)
	})
	if isCode(err, "23505") { // signed up a moment ago by a concurrent request
		return s.signIn(ctx, id, p, ident)
	}
	return sub, err
}

// ExternalIdentity is one of a User's bindings, as an admin sees it.
type ExternalIdentity struct {
	Provider  string    `json:"provider" doc:"Provider ID"`
	Name      string    `json:"name" doc:"The Provider's name"`
	Enabled   bool      `json:"enabled" doc:"Whether the Provider is enabled: it signs in only then"`
	CreatedAt time.Time `json:"createdAt" doc:"When it was bound"`
}

// ExternalIdentities lists the User's bindings in the login page's order.
func (s *Store) ExternalIdentities(ctx context.Context, userID string) ([]ExternalIdentity, error) {
	rows, err := s.q.ExternalIdentities(ctx, userID)
	out := []ExternalIdentity{}
	for _, r := range rows {
		out = append(out, ExternalIdentity{Provider: r.Provider, Name: r.Name, Enabled: r.Enabled, CreatedAt: r.CreatedAt.Time})
	}
	return out, err
}

// provider builds the enabled Provider id.
func (s *Store) provider(ctx context.Context, id string) (Redirect, error) {
	return s.build(ctx, id, true)
}

// build returns the Provider instance for the current version of id's
// settings, building it only when no instance of that version is cached;
// with enabledOnly, a disabled one is ErrNotFound.
func (s *Store) build(ctx context.Context, id string, enabledOnly bool) (Redirect, error) {
	r, err := s.q.GetProvider(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && enabledOnly && !r.Enabled {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	// Serialise cache misses: concurrent first requests for one Provider
	// must share the instance they build (and its token/backoff state).
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.cache[id]; ok && b.version == r.Version && b.createdAt.Equal(r.CreatedAt.Time) {
		return b.provider, nil
	}
	t := GetType(r.Type)
	if t == nil {
		return nil, fmt.Errorf("provider type %q is not in this build", r.Type)
	}
	config, err := s.secrets(ctx, s.q, id)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(r.Config, &config); err != nil {
		return nil, err
	}
	p, err := t.New(config)
	if err != nil {
		return nil, err
	}
	s.cache[id] = built{version: r.Version, createdAt: r.CreatedAt.Time, provider: p}
	return p, nil
}

// Unbind removes the User's External Identity at the Provider id, unless it
// is their last way to sign in, then runs the Provider's unlink hook.
// Audited as done by by: the User, or an admin.
func (s *Store) Unbind(ctx context.Context, userID, id string, by audit.Actor) error {
	subject, sealedToken, err := s.ids.RemoveExternalIdentity(ctx, userID, id, by)
	if err != nil {
		return err
	}
	s.unlink(ctx, userID, id, subject, sealedToken)
	return nil
}

// DeleteUser deletes the User by del (account deletion, 注销), which takes
// their External Identities with them, then runs each one's unlink hook.
func (s *Store) DeleteUser(ctx context.Context, userID string, del func(context.Context, string) error) error {
	rows, err := s.q.UserExternalIdentities(ctx, userID)
	if err != nil {
		return err
	}
	if err := del(ctx, userID); err != nil {
		return err
	}
	for _, r := range rows {
		s.unlink(ctx, userID, r.Provider, r.Subject, r.Token)
	}
	return nil
}

// unlink runs the unlink hook of the Provider id, enabled or not, for an
// External Identity just removed. Best effort: a failure is audited, and
// the External Identity stays gone.
func (s *Store) unlink(ctx context.Context, userID, id, subject string, sealed []byte) {
	if sealed == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	err := func() error {
		p, err := s.build(ctx, id, false)
		if err != nil {
			return err
		}
		u, ok := p.(Unlinker)
		if !ok {
			return nil
		}
		token, err := s.keyring.Open(sealed, tokenAAD(id, subject))
		if err != nil {
			return err
		}
		return u.Unlink(ctx, string(token))
	}()
	if err == nil {
		return
	}
	slog.Warn("provider unlink", "provider", id, "err", err)
	detail, _ := json.Marshal(map[string]string{"provider": id, "error": err.Error()})
	if err := s.q.Audit(ctx, sqlc.AuditParams{Event: "provider.unlink_failed", Sub: pgtype.Text{String: userID, Valid: true}, Detail: detail}); err != nil {
		slog.Error("provider unlink: audit", "err", err)
	}
}

// sealToken seals the token ident keeps at the Provider id, nil for none.
func (s *Store) sealToken(id string, ident Identity) ([]byte, error) {
	if ident.Token == "" {
		return nil, nil
	}
	return s.keyring.Seal([]byte(ident.Token), tokenAAD(id, ident.Subject))
}

// secrets opens a Provider's stored secret fields.
func (s *Store) secrets(ctx context.Context, q *sqlc.Queries, id string) (map[string]string, error) {
	rows, err := q.ProviderSecrets(ctx, id)
	if err != nil {
		return nil, err
	}
	sealed := make([]pluginconfig.Sealed, len(rows))
	for i, r := range rows {
		sealed[i] = pluginconfig.Sealed{Field: r.Field, Value: r.Value}
	}
	return pluginconfig.NewSecrets(s.keyring, "provider", id).Open(sealed)
}

func tokenAAD(id, subject string) []byte {
	return []byte("external_identity:" + id + ":" + subject)
}

func hash(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func isCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
