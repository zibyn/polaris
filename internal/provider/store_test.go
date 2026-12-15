package provider_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/provider"
	_ "github.com/zibyn/polaris/internal/provider/apple"
	_ "github.com/zibyn/polaris/internal/provider/oauth2"
	"github.com/zibyn/polaris/internal/provider/wecom"
)

type wecomAPI struct {
	gettokens int
	calls     int
	secret    string // the last secret gettoken was asked with
}

// startWeCom runs a fake qyapi for the wecom Provider type.
func startWeCom(t *testing.T) *wecomAPI {
	t.Helper()
	api := &wecomAPI{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cgi-bin/gettoken", func(w http.ResponseWriter, r *http.Request) {
		api.calls++
		api.secret = r.URL.Query().Get("corpsecret")
		if r.URL.Query().Get("corpid") != "ww1" || api.secret != "shh" {
			_, _ = w.Write([]byte(`{"errcode":40001,"errmsg":"invalid credential"}`))
			return
		}
		api.gettokens++
		_, _ = fmt.Fprintf(w, `{"errcode":0,"errmsg":"ok","access_token":"at%d","expires_in":7200}`, api.gettokens)
	})
	mux.HandleFunc("GET /cgi-bin/auth/getuserinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != fmt.Sprintf("at%d", api.gettokens) {
			_, _ = w.Write([]byte(`{"errcode":42001,"errmsg":"access_token expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok","userid":"ZhangSan"}`))
	})
	mux.HandleFunc("GET /cgi-bin/user/get", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != fmt.Sprintf("at%d", api.gettokens) || r.URL.Query().Get("userid") != "zhangsan" {
			_, _ = w.Write([]byte(`{"errcode":60111,"errmsg":"userid not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok","userid":"zhangsan","name":"张三"}`))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	login, endpoint := wecom.Login, wecom.API
	wecom.Login, wecom.API = ts.URL, ts.URL
	t.Cleanup(func() { wecom.Login, wecom.API = login, endpoint })
	return api
}

func newStore(t *testing.T) (*provider.Store, *pgxpool.Pool, *crypt.Keyring) {
	t.Helper()
	ctx := context.Background()
	pool := dbtest.Fresh(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypt.NewKeyring(1, map[byte][]byte{1: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return provider.NewStore(pool, keyring, identity.New(pool, keyring)), pool, keyring
}

func createWeCom(t *testing.T, store *provider.Store, secret string) {
	t.Helper()
	config := map[string]string{"corp_id": "ww1", "agent_id": "1000002", "secret": secret}
	if err := store.Create(context.Background(), "corp", "wecom", "WeCom", config, audit.User("")); err != nil {
		t.Fatal(err)
	}
}

// signInWeCom runs a complete WeCom sign-in request through the Store:
// Begin asks for the redirect, Finish takes the callback back.
func signInWeCom(t *testing.T, store *provider.Store, id string) error {
	t.Helper()
	ctx := context.Background()
	const binder = "binder"
	to, err := store.Begin(ctx, "https://auth.example", id, "authn-session", binder)
	if err != nil {
		return err
	}
	u, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Finish(ctx, "https://auth.example", id,
		url.Values{"state": {u.Query().Get("state")}, "code": {"c"}}, binder, "")
	return err
}

func TestProviderStoreReusesTheInstanceAcrossRequests(t *testing.T) {
	api := startWeCom(t)
	store, _, _ := newStore(t)
	createWeCom(t, store, "shh")

	for range 2 {
		if err := signInWeCom(t, store, "corp"); err != nil {
			t.Fatal(err)
		}
	}
	if api.gettokens != 1 {
		t.Errorf("gettoken called %d times across requests, want 1", api.gettokens)
	}
}

func TestProviderStoreKeepsFailureBackoffAcrossRequests(t *testing.T) {
	api := startWeCom(t)
	store, _, _ := newStore(t)
	createWeCom(t, store, "wrong")

	for range 3 {
		err := signInWeCom(t, store, "corp")
		if err == nil || !strings.Contains(err.Error(), "invalid credential") {
			t.Fatalf("err %v, want invalid credential", err)
		}
	}
	if api.calls != 1 {
		t.Errorf("gettoken called %d times across requests, want 1", api.calls)
	}
}

func TestProviderStoreRebuildsAfterDisableAndEnable(t *testing.T) {
	api := startWeCom(t)
	store, _, _ := newStore(t)
	createWeCom(t, store, "shh")
	ctx := context.Background()
	if err := signInWeCom(t, store, "corp"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetEnabled(ctx, "corp", false, audit.User("")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Begin(ctx, "https://auth.example", "corp", "authn-session", "binder"); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("Begin on disabled provider: %v, want ErrNotFound", err)
	}
	if err := store.SetEnabled(ctx, "corp", true, audit.User("")); err != nil {
		t.Fatal(err)
	}
	if err := signInWeCom(t, store, "corp"); err != nil {
		t.Fatal(err)
	}
	if api.gettokens != 2 {
		t.Errorf("gettoken called %d times, want 2 after disable and enable", api.gettokens)
	}
}

func TestProviderStoreRebuildsAfterUpdate(t *testing.T) {
	api := startWeCom(t)
	store, _, _ := newStore(t)
	createWeCom(t, store, "wrong")
	ctx := context.Background()
	if err := signInWeCom(t, store, "corp"); err == nil {
		t.Fatal("sign-in with the wrong secret succeeded")
	}
	config := map[string]string{"corp_id": "ww1", "agent_id": "1000002", "secret": "shh"}
	if err := store.Update(ctx, "corp", "WeCom", config, audit.User("")); err != nil {
		t.Fatal(err)
	}
	if err := signInWeCom(t, store, "corp"); err != nil {
		t.Fatal(err)
	}
	if api.gettokens != 1 || api.secret != "shh" {
		t.Errorf("gettoken called %d times with %q, want 1 with the new secret", api.gettokens, api.secret)
	}
}

func TestProviderStoreRebuildsAfterDeleteAndRecreate(t *testing.T) {
	api := startWeCom(t)
	store, _, _ := newStore(t)
	createWeCom(t, store, "wrong")
	ctx := context.Background()
	if err := signInWeCom(t, store, "corp"); err == nil {
		t.Fatal("sign-in with the wrong secret succeeded")
	}
	if err := store.Delete(ctx, "corp", audit.User("")); err != nil {
		t.Fatal(err)
	}
	createWeCom(t, store, "shh")
	if err := signInWeCom(t, store, "corp"); err != nil {
		t.Fatal(err)
	}
	if api.gettokens != 1 {
		t.Errorf("gettoken called %d times, want 1 after delete and recreate", api.gettokens)
	}
}

// slowRedirect is a Provider type whose New can be blocked by a test, to
// observe how many instances concurrent cache misses build.
type slowRedirect struct{}

func (slowRedirect) AuthURL(context.Context, string, string, string, string) (string, error) {
	return "https://auth.example/authorize", nil
}
func (slowRedirect) Callback(context.Context, url.Values, string, string, string) (provider.Identity, error) {
	return provider.Identity{Subject: "s"}, nil
}

type buildGate struct {
	mu      sync.Mutex
	builds  int
	entered chan struct{}
	release chan struct{}
}

var slowBuild atomic.Pointer[buildGate]

func init() {
	provider.Register(provider.Type{
		Key:  "slowtest",
		Name: "Slow",
		New: func(map[string]string) (provider.Redirect, error) {
			if g := slowBuild.Load(); g != nil {
				g.mu.Lock()
				g.builds++
				g.mu.Unlock()
				g.entered <- struct{}{}
				<-g.release
			}
			return slowRedirect{}, nil
		},
	})
}

func TestProviderStoreBuildsOnceForConcurrentMisses(t *testing.T) {
	store, _, _ := newStore(t)
	ctx := context.Background()
	if err := store.Create(ctx, "slow", "slowtest", "Slow", map[string]string{}, audit.User("")); err != nil {
		t.Fatal(err)
	}
	g := &buildGate{entered: make(chan struct{}, 20), release: make(chan struct{})}
	slowBuild.Store(g)
	defer slowBuild.Store(nil)

	const n = 10
	var start, done sync.WaitGroup
	start.Add(1)
	errs := make(chan error, n)
	for range n {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			_, err := store.Begin(ctx, "https://auth.example", "slow", "authn", "binder")
			errs <- err
		}()
	}
	start.Done()
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("New was never called")
	}
	// A serialised miss lets no second builder enter; without serialisation
	// the other goroutines reach New too.
	select {
	case <-g.entered:
	case <-time.After(300 * time.Millisecond):
	}
	close(g.release)
	done.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	g.mu.Lock()
	builds := g.builds
	g.mu.Unlock()
	if builds != 1 {
		t.Errorf("New built %d instances for concurrent misses, want 1", builds)
	}
}

// Replica B keeps the instance it cached. Deleting and recreating the
// Provider on replica A restarts version at 1 with a new created_at and
// settings; B must build the new one, not reuse the old instance.
func TestProviderStoreRebuildsAfterDeleteAndRecreateOnAnotherReplica(t *testing.T) {
	api := startWeCom(t)
	a, pool, keyring := newStore(t)
	b := provider.NewStore(pool, keyring, identity.New(pool, keyring))
	createWeCom(t, a, "wrong")
	ctx := context.Background()
	if err := signInWeCom(t, b, "corp"); err == nil {
		t.Fatal("sign-in with the wrong secret succeeded")
	}
	var oldCreated time.Time
	if err := pool.QueryRow(ctx, "SELECT created_at FROM providers WHERE id = 'corp'").Scan(&oldCreated); err != nil {
		t.Fatal(err)
	}
	if err := a.Delete(ctx, "corp", audit.User("")); err != nil {
		t.Fatal(err)
	}
	createWeCom(t, a, "shh")
	var newCreated time.Time
	if err := pool.QueryRow(ctx, "SELECT created_at FROM providers WHERE id = 'corp'").Scan(&newCreated); err != nil {
		t.Fatal(err)
	}
	if !newCreated.After(oldCreated) {
		t.Fatalf("recreated created_at %v is not after %v", newCreated, oldCreated)
	}
	if err := signInWeCom(t, b, "corp"); err != nil {
		t.Fatalf("sign-in on replica B after recreate: %v", err)
	}
	if api.gettokens != 1 || api.secret != "shh" {
		t.Errorf("gettoken called %d times with %q, want 1 with the new secret", api.gettokens, api.secret)
	}
}

// Disabling and enabling on replica A invalidates replica B's cached
// instance (its cached WeCom token must not survive).
func TestProviderStoreDisableAndEnableInvalidatesAnotherReplica(t *testing.T) {
	api := startWeCom(t)
	a, pool, keyring := newStore(t)
	b := provider.NewStore(pool, keyring, identity.New(pool, keyring))
	createWeCom(t, a, "shh")
	ctx := context.Background()
	if err := signInWeCom(t, b, "corp"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetEnabled(ctx, "corp", false, audit.User("")); err != nil {
		t.Fatal(err)
	}
	if err := a.SetEnabled(ctx, "corp", true, audit.User("")); err != nil {
		t.Fatal(err)
	}
	if err := signInWeCom(t, b, "corp"); err != nil {
		t.Fatal(err)
	}
	if api.gettokens != 2 {
		t.Errorf("gettoken called %d times, want 2 after disable and enable on another replica", api.gettokens)
	}
}

func TestProviderStoreValidatesConfig(t *testing.T) {
	store, _, _ := newStore(t)
	ctx := context.Background()
	owner := audit.User("")
	for name, tc := range map[string]struct {
		typ    string
		config map[string]string
		want   string
	}{
		"missing required": {
			"wecom", map[string]string{"agent_id": "1", "secret": "s"}, "企业 ID 必填",
		},
		"missing secret": {
			"wecom", map[string]string{"corp_id": "ww1", "agent_id": "1"}, "Secret 必填",
		},
		"bad url": {
			"oauth2", map[string]string{
				"authorization_endpoint": "not a url", "token_endpoint": "https://t.example",
				"userinfo_endpoint": "https://u.example", "client_id": "c", "client_secret": "s", "user_id_field": "sub",
			}, "Authorization endpoint 须为 http(s) URL",
		},
		"plugin refuses": {
			"apple", map[string]string{
				"team_id": "T", "key_id": "K", "private_key": "nope", "services_id": "S",
			}, "私钥不是 .p8 文件的内容",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := store.Create(ctx, strings.ReplaceAll(name, " ", "-"), tc.typ, "P", tc.config, owner)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Create: %v, want %q", err, tc.want)
			}
		})
	}
	// Optional fields left out are accepted.
	oauth2 := map[string]string{
		"authorization_endpoint": "https://a.example", "token_endpoint": "https://t.example",
		"userinfo_endpoint": "https://u.example", "client_id": "c", "client_secret": "s", "user_id_field": "sub",
	}
	if err := store.Create(ctx, "oauth", "oauth2", "OAuth2", oauth2, owner); err != nil {
		t.Errorf("optional fields left out: %v", err)
	}
}

func TestProviderStoreKeepsImmutableAndSecretFields(t *testing.T) {
	api := startWeCom(t)
	store, pool, keyring := newStore(t)
	createWeCom(t, store, "shh")
	ctx := context.Background()
	owner := audit.User("")

	err := store.Update(ctx, "corp", "WeCom", map[string]string{"corp_id": "ww2", "agent_id": "1000002"}, owner)
	if err == nil || !strings.Contains(err.Error(), "企业 ID 添加后不能修改") {
		t.Errorf("changing an immutable field: %v", err)
	}
	if err := store.Update(ctx, "corp", "WeCom", map[string]string{"corp_id": "ww1", "agent_id": "1000002"}, owner); err != nil {
		t.Fatalf("update keeping the secret: %v", err)
	}

	// Another Store with the same master key builds with the retained secret.
	other := provider.NewStore(pool, keyring, identity.New(pool, keyring))
	if err := signInWeCom(t, other, "corp"); err != nil {
		t.Fatal(err)
	}
	if api.secret != "shh" {
		t.Errorf("gettoken asked with secret %q, want the retained one", api.secret)
	}
	list, err := store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Config["corp_id"] != "ww1" || list[0].Config["agent_id"] != "1000002" ||
		list[0].Config["secret"] != "" || list[0].Secrets["secret"].IsZero() {
		t.Errorf("settings: %+v", list)
	}
}
