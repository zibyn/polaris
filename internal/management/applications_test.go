package management_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/oidcstore"
)

type application struct {
	ClientID               string
	Name                   string
	Type                   string
	Builtin                bool
	RedirectURIs           []string
	DefaultAPI             string
	SessionIdleTimeout     int
	RefreshTokens          bool
	WebhookURL             string
	WebhookSecretUpdatedAt *time.Time
	AppleAppIDs            []string
	AndroidApps            []struct {
		PackageName            string
		SHA256CertFingerprints []string
	}
}

const fingerprint = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"

func TestManageApplications(t *testing.T) {
	e := start(t)
	e.user("RO", []string{"readonly"})
	owner, ro := e.token(e.owner, nil), e.token("RO", nil)
	e.call("PUT", owner, apiPath(track), map[string]any{"name": "Track"}, nil)

	settings := map[string]any{
		"name": "导航 Web", "redirectUris": []string{"https://track.example/cb"}, "postLogoutRedirectUris": []string{},
		"defaultApi": track, "sessionIdleTimeout": 7 * 86400, "refreshTokens": true,
		"webhookUrl": "https://track.example/hook", "webhookSecret": "s3cret",
		"appleAppIds": []string{}, "androidApps": []any{},
	}
	if code := e.call("POST", ro, "/applications", map[string]any{"type": "confidential", "settings": settings}, nil); code != 403 {
		t.Errorf("readonly creates: %d", code)
	}
	var created struct {
		Application application
		Secret      string
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "confidential", "settings": settings}, &created); code != 200 || created.Secret == "" {
		t.Fatalf("create: %d %+v", code, created)
	}
	a := created.Application
	if a.ClientID == "" || a.Type != "confidential" || a.DefaultAPI != track || a.SessionIdleTimeout != 7*86400 ||
		a.WebhookURL != "https://track.example/hook" || a.WebhookSecretUpdatedAt == nil {
		t.Errorf("created: %+v", a)
	}
	path := "/applications/" + a.ClientID
	secret := func() string {
		var c struct{ Secret string }
		if err := e.pool.QueryRow(t.Context(), "SELECT encode(secret_hash, 'hex') FROM applications WHERE client_id = $1", a.ClientID).Scan(&c.Secret); err != nil {
			t.Fatal(err)
		}
		return c.Secret
	}
	if err := oidcstore.VerifyClientSecret(t.Context(), secret(), created.Secret); err != nil {
		t.Errorf("the secret shown does not authenticate: %v", err)
	}

	// Edit: an empty webhook secret keeps the stored one.
	settings["name"], settings["webhookSecret"], settings["defaultApi"] = "导航后台", "", ""
	settings["appleAppIds"] = []string{"ABCDE12345.com.example.track"}
	settings["androidApps"] = []any{map[string]any{"packageName": "com.example.track", "sha256CertFingerprints": []string{fingerprint}}}
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("update: %d", code)
	}
	var got application
	if code := e.get(ro, path, &got); code != 200 || got.Name != "导航后台" || got.DefaultAPI != "" ||
		got.WebhookSecretUpdatedAt == nil || len(got.AppleAppIDs) != 1 || got.AndroidApps[0].SHA256CertFingerprints[0] != fingerprint {
		t.Errorf("after update: %d %+v", code, got)
	}

	for name, edit := range map[string]func(map[string]any){
		"unknown API":           func(s map[string]any) { s["defaultApi"] = "https://nope.example" },
		"the Management API":    func(s map[string]any) { s["defaultApi"] = identity.ManagementAPI },
		"the Account API":       func(s map[string]any) { s["defaultApi"] = identity.AccountAPI },
		"relative redirect URI": func(s map[string]any) { s["redirectUris"] = []string{"/cb"} },
		"bad Apple app ID":      func(s map[string]any) { s["appleAppIds"] = []string{"com.example.track"} },
		"bad fingerprint": func(s map[string]any) {
			s["androidApps"] = []any{map[string]any{"packageName": "com.example.track", "sha256CertFingerprints": []string{"AB"}}}
		},
	} {
		s := map[string]any{}
		for k, v := range settings {
			s[k] = v
		}
		edit(s)
		if code := e.call("PUT", owner, path, s, nil); code != 422 {
			t.Errorf("%s: %d, want 422", name, code)
		}
	}
	// A webhook URL needs a signing key.
	var pub struct{ Application application }
	pubSettings := map[string]any{"name": "App", "redirectUris": []string{"com.example.track:/cb"}, "postLogoutRedirectUris": []string{},
		"defaultApi": track, "refreshTokens": true, "webhookUrl": "https://x.example/hook", "appleAppIds": []string{}, "androidApps": []any{}}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": pubSettings}, nil); code != 422 {
		t.Errorf("webhook without a key: %d", code)
	}
	pubSettings["webhookUrl"] = ""
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": pubSettings}, &pub); code != 200 || pub.Application.Type != "public" {
		t.Errorf("create public: %d", code)
	}

	// A new secret replaces the old one; public Applications have none.
	old := secret()
	var rotated struct{ Secret string }
	if code := e.call("POST", owner, path+"/secret", nil, &rotated); code != 200 || rotated.Secret == created.Secret || secret() == old {
		t.Errorf("rotate: %d", code)
	}
	if code := e.call("POST", owner, "/applications/"+pub.Application.ClientID+"/secret", nil, nil); code != 409 {
		t.Errorf("rotate a public Application's secret: %d", code)
	}

	// The console and the account center are built in.
	var list struct{ Applications []application }
	if code := e.get(ro, "/applications", &list); code != 200 || len(list.Applications) != 4 || !list.Applications[1].Builtin {
		t.Errorf("list: %d %+v", code, list)
	}
	if code := e.call("PUT", owner, "/applications/polaris-console", settings, nil); code != 409 {
		t.Errorf("edit the console: %d", code)
	}
	if code := e.call("DELETE", owner, "/applications/polaris-console", nil, nil); code != 409 {
		t.Errorf("delete the console: %d", code)
	}
	if code := e.call("DELETE", owner, path, nil, nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code := e.get(ro, path, nil); code != 404 {
		t.Errorf("deleted Application: %d", code)
	}
}

// m2mSettings is the settings an M2M Application is created with: a name, one
// default API, a secret, and no login (ADR 0015).
func m2mSettings(defaultAPI string) map[string]any {
	return map[string]any{
		"name": "对账任务", "redirectUris": []string{}, "postLogoutRedirectUris": []string{},
		"defaultApi": defaultAPI, "refreshTokens": false, "appleAppIds": []string{}, "androidApps": []any{},
	}
}

// A Web Application may name a back-channel logout URI; Apps and M2M
// Applications have no back end to tell.
func TestBackchannelLogoutURI(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	settings := map[string]any{"name": "Web", "redirectUris": []string{"https://web.example/cb"}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "backchannelLogoutUri": "https://web.example/logout", "appleAppIds": []string{}, "androidApps": []any{}}
	var created struct {
		Application struct{ ClientID, BackchannelLogoutURI string }
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "confidential", "settings": settings}, &created); code != 200 ||
		created.Application.BackchannelLogoutURI != "https://web.example/logout" {
		t.Fatalf("create: %d %+v", code, created)
	}
	path := "/applications/" + created.Application.ClientID
	settings["backchannelLogoutUri"] = "https://web.example/logout#x"
	if code := e.call("PUT", owner, path, settings, nil); code != 422 {
		t.Errorf("URI with a fragment: %d", code)
	}
	settings["backchannelLogoutUri"] = ""
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("clear: %d", code)
	}
	var got struct{ BackchannelLogoutURI string }
	if e.get(owner, path, &got); got.BackchannelLogoutURI != "" {
		t.Errorf("after clearing: %+v", got)
	}

	settings["backchannelLogoutUri"] = "https://web.example/logout"
	settings["redirectUris"] = []string{"com.example.app:/cb"}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": settings}, nil); code != 422 {
		t.Errorf("public Application: %d", code)
	}
	e.call("PUT", owner, apiPath(track), map[string]any{"name": "Track"}, nil)
	m2m := m2mSettings(track)
	m2m["backchannelLogoutUri"] = "https://web.example/logout"
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2m}, nil); code != 422 {
		t.Errorf("M2M Application: %d", code)
	}
}

// An Application may name its 首页地址, the account center's way back to it
// (ADR 0034): https, or http on localhost only.
func TestApplicationHomeURL(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	settings := map[string]any{"name": "Web", "redirectUris": []string{"https://web.example/cb"}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "homeUrl": "https://web.example/", "appleAppIds": []string{}, "androidApps": []any{}}
	var created struct {
		Application struct{ ClientID, HomeURL string }
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "confidential", "settings": settings}, &created); code != 200 ||
		created.Application.HomeURL != "https://web.example/" {
		t.Fatalf("create: %d %+v", code, created)
	}
	path := "/applications/" + created.Application.ClientID
	for u, want := range map[string]int{
		"http://localhost:3000/":  204,
		"http://127.0.0.1:8080":   204,
		"http://[::1]/":           204,
		"http://web.example/":     422,
		"https://web.example/#x":  422,
		"https://web.example/#":   422,
		"javascript:alert(1)":     422,
		"/relative":               422,
		"https://":                422,
		"http://localhost.evil/":  422,
		"https://web.example/app": 204,
	} {
		settings["homeUrl"] = u
		if code := e.call("PUT", owner, path, settings, nil); code != want {
			t.Errorf("%q: %d, want %d", u, code, want)
		}
	}
	settings["homeUrl"] = ""
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("clear: %d", code)
	}
	var got struct{ HomeURL string }
	if e.get(owner, path, &got); got.HomeURL != "" {
		t.Errorf("after clearing: %+v", got)
	}
	e.call("PUT", owner, apiPath(track), map[string]any{"name": "Track"}, nil)
	m2m := m2mSettings(track)
	m2m["homeUrl"] = "https://web.example/"
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2m}, nil); code != 422 {
		t.Errorf("M2M Application: %d", code)
	}
}

// TestManageM2MApplication covers the M2M Application type: a backend service
// that calls one API as itself (ADR 0015). It has a secret and a default API,
// no login, and its default API cannot be changed later.
func TestManageM2MApplication(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	e.call("PUT", owner, apiPath(track), map[string]any{"name": "Track"}, nil)

	// It needs a default API; it cannot be the Account API.
	for name, s := range map[string]map[string]any{
		"no default API":  m2mSettings(""),
		"the Account API": m2mSettings(identity.AccountAPI),
		"a redirect URI": func() map[string]any {
			s := m2mSettings(track)
			s["redirectUris"] = []string{"https://track.example/cb"}
			return s
		}(),
		"a native App": func() map[string]any {
			s := m2mSettings(track)
			s["appleAppIds"] = []string{"ABCDE12345.com.example.track"}
			return s
		}(),
	} {
		if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": s}, nil); code != 422 {
			t.Errorf("%s: %d, want 422", name, code)
		}
	}

	var created struct {
		Application application
		Secret      string
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2mSettings(track)}, &created); code != 200 || created.Secret == "" {
		t.Fatalf("create: %d %+v", code, created)
	}
	a := created.Application
	if a.Type != "m2m" || a.DefaultAPI != track || len(a.RedirectURIs) != 0 {
		t.Errorf("created: %+v", a)
	}
	var hash string
	if err := e.pool.QueryRow(t.Context(), "SELECT encode(secret_hash, 'hex') FROM applications WHERE client_id = $1", a.ClientID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if err := oidcstore.VerifyClientSecret(t.Context(), hash, created.Secret); err != nil {
		t.Errorf("the secret shown does not authenticate: %v", err)
	}
	path := "/applications/" + a.ClientID

	// The default API is fixed once it exists; the rest of the settings are
	// not.
	if code := e.call("PUT", owner, path, m2mSettings(identity.ManagementAPI), nil); code != 422 {
		t.Errorf("change the default API: %d, want 422", code)
	}
	renamed := m2mSettings(track)
	renamed["name"] = "对账任务 v2"
	if code := e.call("PUT", owner, path, renamed, nil); code != 204 {
		t.Errorf("rename: %d", code)
	}

	// The Management API is a valid default API for an M2M Application, and
	// rotating its secret replaces the old one.
	mgmt := m2mSettings(identity.ManagementAPI)
	mgmt["name"] = "运维脚本"
	var onMgmt struct{ Application application }
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": mgmt}, &onMgmt); code != 200 || onMgmt.Application.DefaultAPI != identity.ManagementAPI {
		t.Errorf("m2m on the Management API: %d %+v", code, onMgmt)
	}
	var rotated struct{ Secret string }
	if code := e.call("POST", owner, path+"/secret", nil, &rotated); code != 200 || rotated.Secret == created.Secret {
		t.Errorf("rotate: %d", code)
	}
}

// wellKnown fetches a /.well-known/ file without following redirects: what
// Apple's and Google's crawlers do.
func wellKnown(t *testing.T, issuer, path string) (*http.Response, string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(issuer + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// TestWellKnownAssociation is the two files iOS and Android read to allow
// this domain's Passkeys and password autofill in the registered native
// Apps (docs/spec/authentication.md「密码管理器适配」).
func TestWellKnownAssociation(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)

	// Nothing registered yet: both files are still valid JSON, empty.
	for path, want := range map[string]string{
		"/.well-known/apple-app-site-association": `{"webcredentials":{"apps":[]}}`,
		"/.well-known/assetlinks.json":            `[]`,
	} {
		resp, body := wellKnown(t, e.issuer, path)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		var got any
		if json.Unmarshal([]byte(body), &got) != nil || strings.TrimSpace(body) != want {
			t.Errorf("%s: %s, want %s", path, body, want)
		}
	}

	// Register a native App's association; both files answer with it.
	settings := map[string]any{"name": "星选 App", "redirectUris": []string{}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "appleAppIds": []string{"ABCDE12345.com.example.app"},
		"androidApps": []any{map[string]any{"packageName": "com.example.app", "sha256CertFingerprints": []string{fingerprint}}}}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": settings}, nil); code != 200 {
		t.Fatalf("create: %d", code)
	}

	_, body := wellKnown(t, e.issuer, "/.well-known/apple-app-site-association")
	var aasa struct {
		Webcredentials struct {
			Apps []string `json:"apps"`
		} `json:"webcredentials"`
	}
	if json.Unmarshal([]byte(body), &aasa) != nil || len(aasa.Webcredentials.Apps) != 1 || aasa.Webcredentials.Apps[0] != "ABCDE12345.com.example.app" {
		t.Errorf("apple-app-site-association: %s", body)
	}

	_, body = wellKnown(t, e.issuer, "/.well-known/assetlinks.json")
	var statements []struct {
		Relation []string `json:"relation"`
		Target   struct {
			Namespace              string   `json:"namespace"`
			PackageName            string   `json:"package_name"`
			SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
		} `json:"target"`
	}
	if json.Unmarshal([]byte(body), &statements) != nil || len(statements) != 1 {
		t.Fatalf("assetlinks.json: %s", body)
	}
	s := statements[0]
	if len(s.Relation) != 2 || s.Relation[0] != "delegate_permission/common.get_login_creds" || s.Relation[1] != "delegate_permission/common.handle_all_urls" ||
		s.Target.Namespace != "android_app" || s.Target.PackageName != "com.example.app" ||
		len(s.Target.SHA256CertFingerprints) != 1 || s.Target.SHA256CertFingerprints[0] != fingerprint {
		t.Errorf("statement: %+v", s)
	}
}

// An M2M Application holds Roles on its one default API; its
// client_credentials token carries them (ADR 0015). Only an m2m Application
// may hold any, Management API Roles need admin-roles:assign, and 「所有者」
// never goes to an Application.
func TestM2MApplicationRoles(t *testing.T) {
	e := start(t)
	e.trackAPI() // track with viewer/editor
	e.user("RO", []string{"readonly"})
	e.user("ADMIN", []string{"admin"})
	owner, ro, admin := e.token(e.owner, nil), e.token("RO", nil), e.token("ADMIN", nil)

	m2m := func(defaultAPI string) string {
		t.Helper()
		var created struct{ Application application }
		if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2mSettings(defaultAPI)}, &created); code != 200 {
			t.Fatalf("create m2m: %d", code)
		}
		return created.Application.ClientID
	}
	batch := m2m(track)
	path := "/applications/" + batch + "/roles"
	var held struct {
		API   string
		Roles []string
	}
	set := func(tok string, roles ...string) int {
		return e.call("PUT", tok, path, map[string]any{"roles": append([]string{}, roles...)}, nil)
	}

	// Listed for anyone who may read Applications; empty at first.
	if code := e.get(ro, path, &held); code != 200 || held.API != track || len(held.Roles) != 0 {
		t.Errorf("list: %d %+v", code, held)
	}
	// Assigning needs roles:assign.
	if code := set(ro, "viewer"); code != 403 {
		t.Errorf("readonly assigns: %d", code)
	}
	// Several Roles on its API; setting replaces.
	if code := set(owner, "editor", "viewer"); code != 204 {
		t.Fatalf("assign: %d", code)
	}
	if e.get(owner, path, &held); !slices.Equal(held.Roles, []string{"editor", "viewer"}) {
		t.Errorf("assigned: %+v", held)
	}
	if code := set(owner, "viewer"); code != 204 {
		t.Errorf("replace: %d", code)
	}
	if e.get(owner, path, &held); !slices.Equal(held.Roles, []string{"viewer"}) {
		t.Errorf("replaced: %+v", held)
	}
	// The impact statistic the console shows counts Applications too: editor
	// was taken away, viewer is held by the one Application, no User.
	if r := e.apis(owner)[track].Roles; len(r) != 2 ||
		r[0].Key != "editor" || r[0].Applications != 0 ||
		r[1].Key != "viewer" || r[1].Applications != 1 || r[1].Users != 0 {
		t.Errorf("role impact after replace: %+v", r)
	}
	// Only its default API's Roles: a Role elsewhere is refused.
	if code := e.call("PUT", owner, apiPath("https://other.example"), map[string]any{"name": "Other"}, nil); code != 204 {
		t.Fatalf("define other API: %d", code)
	}
	e.call("PUT", owner, apiPath("https://other.example")+"/roles/boss", map[string]any{"name": "B", "permissions": []string{}}, nil)
	if code := set(owner, "boss"); code != 422 {
		t.Errorf("a Role on another API: %d", code)
	}
	if code := set(owner, "nope"); code != 422 {
		t.Errorf("an unknown Role: %d", code)
	}
	if code := e.call("PUT", owner, "/applications/NOPE/roles", map[string]any{"roles": []string{}}, nil); code != 404 {
		t.Errorf("an unknown Application: %d", code)
	}

	// Only an M2M Application holds Roles: a confidential one refuses.
	var web struct{ Application application }
	e.call("POST", owner, "/applications", map[string]any{"type": "confidential", "settings": map[string]any{
		"name": "导航 Web", "redirectUris": []string{"https://track.example/cb"}, "postLogoutRedirectUris": []string{},
		"defaultApi": track, "refreshTokens": false, "appleAppIds": []string{}, "androidApps": []any{},
	}}, &web)
	if code := e.call("PUT", owner, "/applications/"+web.Application.ClientID+"/roles", map[string]any{"roles": []string{"viewer"}}, nil); code != 422 {
		t.Errorf("a confidential Application holds Roles: %d", code)
	}

	// A Management API Role needs admin-roles:assign, which admin lacks, and
	// 「所有者」never goes to an Application.
	ops := m2m(identity.ManagementAPI)
	opsPath := "/applications/" + ops + "/roles"
	if code := e.call("PUT", admin, opsPath, map[string]any{"roles": []string{"readonly"}}, nil); code != 403 {
		t.Errorf("admin assigns a Management API Role: %d", code)
	}
	if code := e.call("PUT", owner, opsPath, map[string]any{"roles": []string{"readonly"}}, nil); code != 204 {
		t.Errorf("owner assigns a Management API Role: %d", code)
	}
	if code := e.call("PUT", owner, opsPath, map[string]any{"roles": []string{"owner"}}, nil); code != 422 {
		t.Errorf("owner assigns 「所有者」: %d", code)
	}

	// Deleting a Role counts the Applications holding it, then takes them
	// with it once confirmed.
	if code := e.call("DELETE", owner, apiPath(track)+"/roles/viewer", nil, nil); code != 409 {
		t.Errorf("delete a Role an Application holds: %d, want 409", code)
	}
	if code := e.call("DELETE", owner, apiPath(track)+"/roles/viewer?force=true", nil, nil); code != 204 {
		t.Errorf("confirmed: %d", code)
	}
	if e.get(owner, path, &held); len(held.Roles) != 0 {
		t.Errorf("the Application kept %v", held.Roles)
	}
}

// TestRequireRole covers the switch that turns away Users without a Role on
// the Application's default API (#155): it needs a default API, and an M2M
// Application has no Users to turn away.
func TestRequireRole(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	e.call("PUT", owner, apiPath(track), map[string]any{"name": "Track"}, nil)
	settings := map[string]any{"name": "Web", "redirectUris": []string{"https://web.example/cb"}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "requireRole": true, "appleAppIds": []string{}, "androidApps": []any{}}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": settings}, nil); code != 422 {
		t.Errorf("no default API: %d", code)
	}
	settings["defaultApi"] = track
	var created struct {
		Application struct {
			ClientID    string
			RequireRole bool
		}
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": settings}, &created); code != 200 || !created.Application.RequireRole {
		t.Fatalf("create: %d %+v", code, created)
	}
	path := "/applications/" + created.Application.ClientID
	settings["defaultApi"] = ""
	if code := e.call("PUT", owner, path, settings, nil); code != 422 {
		t.Errorf("default API dropped with the switch on: %d", code)
	}
	settings["defaultApi"], settings["requireRole"] = track, false
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("turn off: %d", code)
	}
	var got struct{ RequireRole bool }
	if e.get(owner, path, &got); got.RequireRole {
		t.Errorf("after turning off: %+v", got)
	}
	if ev := e.audited("application.updated"); ev.ByUser != "owner" {
		t.Errorf("audit: %+v", ev)
	}

	m2m := m2mSettings(track)
	m2m["requireRole"] = true
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2m}, nil); code != 422 {
		t.Errorf("M2M Application: %d", code)
	}
}

// An Application follows the instance's login methods unless it names its
// own; the built-in and M2M ones cannot, and an empty set is no set
// (ADR 0027).
func TestApplicationLoginMethods(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	if code := e.call("POST", owner, "/providers", google(nil), nil); code != 204 {
		t.Fatalf("add google: %d", code)
	}
	type methods struct {
		Methods   []string `json:"methods"`
		Providers []string `json:"providers"`
	}
	type app struct {
		ClientID      string
		LoginMethods  *methods
		NoLoginMethod bool
	}
	settings := map[string]any{
		"name": "员工后台", "redirectUris": []string{"https://staff.example/cb"}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "appleAppIds": []string{}, "androidApps": []any{},
	}
	var created struct{ Application app }
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "public", "settings": settings}, &created); code != 200 || created.Application.LoginMethods != nil {
		t.Fatalf("create: %d %+v", code, created)
	}
	path := "/applications/" + created.Application.ClientID

	for name, m := range map[string]any{
		"empty":        map[string]any{"methods": []string{}, "providers": []string{}},
		"unknown kind": map[string]any{"methods": []string{"carrier-pigeon"}, "providers": []string{}},
		"unknown id":   map[string]any{"methods": []string{}, "providers": []string{"nope"}},
	} {
		settings["loginMethods"] = m
		if code := e.call("PUT", owner, path, settings, nil); code != 422 {
			t.Errorf("%s: %d, want 422", name, code)
		}
	}
	settings["loginMethods"] = map[string]any{"methods": []string{"passkey"}, "providers": []string{"google"}}
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("set: %d", code)
	}
	var got app
	e.get(owner, path, &got)
	if got.LoginMethods == nil || !slices.Equal(got.LoginMethods.Methods, []string{"passkey"}) ||
		!slices.Equal(got.LoginMethods.Providers, []string{"google"}) || got.NoLoginMethod {
		t.Errorf("read back: %+v", got)
	}

	// The instance turns Passkeys off and the Provider is deleted: nothing
	// left in common, which the Application says.
	if _, err := e.pool.Exec(t.Context(), "UPDATE settings SET passkey_login = false"); err != nil {
		t.Fatal(err)
	}
	if code := e.call("DELETE", owner, "/providers/google", nil, nil); code != 204 {
		t.Fatalf("delete google: %d", code)
	}
	got = app{}
	e.get(owner, path, &got)
	if got.LoginMethods == nil || len(got.LoginMethods.Providers) != 0 || !got.NoLoginMethod {
		t.Errorf("after the instance changed: %+v", got)
	}

	// Leaving it out follows the instance again.
	delete(settings, "loginMethods")
	if code := e.call("PUT", owner, path, settings, nil); code != 204 {
		t.Fatalf("follow: %d", code)
	}
	got = app{}
	e.get(owner, path, &got)
	if got.LoginMethods != nil || got.NoLoginMethod {
		t.Errorf("following the instance: %+v", got)
	}

	own := map[string]any{"methods": []string{"sms"}, "providers": []string{}}
	m2m := m2mSettings(identity.ManagementAPI)
	m2m["loginMethods"] = own
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "m2m", "settings": m2m}, nil); code != 422 {
		t.Errorf("M2M: %d, want 422", code)
	}
	for _, builtin := range []string{identity.ConsoleClientID, identity.AccountClientID} {
		settings["loginMethods"] = own
		if code := e.call("PUT", owner, "/applications/"+builtin, settings, nil); code != 422 {
			t.Errorf("%s: %d, want 422", builtin, code)
		}
	}
}

// Redirect URIs are absolute URIs of any scheme, at most 2048 bytes and without
// a fragment. Webhook URLs are http(s) with a host (fragment and userinfo
// allowed). Back-Channel Logout URIs are http(s) with a host, without a fragment.
func TestApplicationURLBoundaries(t *testing.T) {
	e := start(t)
	owner := e.token(e.owner, nil)
	base := map[string]any{"name": "Web", "redirectUris": []string{"https://web.example/cb"}, "postLogoutRedirectUris": []string{},
		"refreshTokens": true, "appleAppIds": []string{}, "androidApps": []any{}}
	var created struct {
		Application struct{ ClientID string }
	}
	if code := e.call("POST", owner, "/applications", map[string]any{"type": "confidential", "settings": base}, &created); code != 200 {
		t.Fatalf("create: %d", code)
	}
	path := "/applications/" + created.Application.ClientID
	put := func(edit func(map[string]any)) int {
		s := map[string]any{}
		for k, v := range base {
			s[k] = v
		}
		edit(s)
		return e.call("PUT", owner, path, s, nil)
	}
	long := "https://web.example/" + strings.Repeat("a", 2048-len("https://web.example/"))
	for name, tc := range map[string]struct {
		edit func(map[string]any)
		want int
	}{
		"redirect custom scheme": {func(s map[string]any) { s["redirectUris"] = []string{"com.example.app:/cb"} }, 204},
		"redirect fragment":      {func(s map[string]any) { s["redirectUris"] = []string{"https://web.example/cb#x"} }, 422},
		"redirect trailing hash": {func(s map[string]any) { s["redirectUris"] = []string{"https://web.example/cb#"} }, 422},
		"redirect relative":      {func(s map[string]any) { s["redirectUris"] = []string{"/cb"} }, 422},
		"redirect at 2048":       {func(s map[string]any) { s["redirectUris"] = []string{long} }, 204},
		"redirect over 2048":     {func(s map[string]any) { s["redirectUris"] = []string{long + "a"} }, 422},
		"webhook http":           {func(s map[string]any) { s["webhookUrl"], s["webhookSecret"] = "http://web.example/h", "x" }, 204},
		"webhook fragment":       {func(s map[string]any) { s["webhookUrl"], s["webhookSecret"] = "https://web.example/h#x", "x" }, 204},
		"webhook userinfo":       {func(s map[string]any) { s["webhookUrl"], s["webhookSecret"] = "https://u:p@web.example/h", "x" }, 204},
		"webhook no host":        {func(s map[string]any) { s["webhookUrl"], s["webhookSecret"] = "https://", "x" }, 422},
		"webhook ftp":            {func(s map[string]any) { s["webhookUrl"], s["webhookSecret"] = "ftp://web.example/h", "x" }, 422},
		"backchannel http":       {func(s map[string]any) { s["backchannelLogoutUri"] = "http://web.example/l" }, 204},
		"backchannel fragment":   {func(s map[string]any) { s["backchannelLogoutUri"] = "https://web.example/l#x" }, 422},
		"backchannel trailing #": {func(s map[string]any) { s["backchannelLogoutUri"] = "https://web.example/l#" }, 422},
		"backchannel no host":    {func(s map[string]any) { s["backchannelLogoutUri"] = "https:///l" }, 422},
	} {
		if code := put(tc.edit); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
}
