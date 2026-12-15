package channel_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/channel"
	_ "github.com/zibyn/polaris/internal/channel/smtp"
	_ "github.com/zibyn/polaris/internal/channel/webhook"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/dbtest"
)

func newChannelStore(t *testing.T) (*channel.Store, *pgxpool.Pool, *crypt.Keyring) {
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
	return channel.NewStore(pool, keyring), pool, keyring
}

func TestChannelStoreValidatesConfig(t *testing.T) {
	store, _, _ := newChannelStore(t)
	ctx := context.Background()
	owner := audit.User("")
	for name, tc := range map[string]struct {
		plugin string
		config map[string]string
		want   string
	}{
		"missing required": {"smtp", map[string]string{"port": "25", "from": "a@example.com"}, "服务器 必填"},
		"missing secret":   {"webhook", map[string]string{"url": "https://h.example"}, "签名密钥 必填"},
		"bad number":       {"smtp", map[string]string{"host": "h", "port": "abc", "from": "a@example.com"}, "端口 须为整数"},
		"bad url":          {"webhook", map[string]string{"url": "ftp://h.example", "secret": "s"}, "URL 须为 http(s) URL"},
		"plugin refuses":   {"smtp", map[string]string{"host": "h", "port": "25", "from": "nope"}, "发件人须为邮箱地址"},
	} {
		t.Run(name, func(t *testing.T) {
			err := store.Put(ctx, "email", tc.plugin, tc.config, owner)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Put: %v, want %q", err, tc.want)
			}
		})
	}
	// Optional fields left out are accepted.
	if err := store.Put(ctx, "email", "smtp", map[string]string{"host": "h", "port": "25", "from": "a@example.com"}, owner); err != nil {
		t.Errorf("optional fields left out: %v", err)
	}
}

func TestChannelStoreKeepsSecretsForBothStoresAndSettings(t *testing.T) {
	store, pool, keyring := newChannelStore(t)
	ctx := context.Background()
	owner := audit.User("")
	codes := make(chan string, 2)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		tv, v1, _ := strings.Cut(r.Header.Get("X-Polaris-Signature"), ",v1=")
		mac := hmac.New(sha256.New, []byte("s3cret"))
		mac.Write([]byte(strings.TrimPrefix(tv, "t=") + "."))
		mac.Write(body)
		if v1 != hex.EncodeToString(mac.Sum(nil)) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		var p struct{ Code string }
		_ = json.Unmarshal(body, &p)
		codes <- p.Code
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	if err := store.Put(ctx, "email", "webhook", map[string]string{"url": ts.URL, "secret": "s3cret"}, owner); err != nil {
		t.Fatal(err)
	}
	// Another Store with the same master key opens the sealed secret.
	other := channel.NewStore(pool, keyring)
	send := func() {
		t.Helper()
		ch, err := other.Channel(ctx, "email")
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.Send(ctx, "a@example.com", "123456"); err != nil {
			t.Fatal(err)
		}
		if got := <-codes; got != "123456" {
			t.Errorf("receiver got code %q", got)
		}
	}
	send()

	// Leaving the secret empty keeps the stored one.
	if err := store.Put(ctx, "email", "webhook", map[string]string{"url": ts.URL}, owner); err != nil {
		t.Fatal(err)
	}
	send()

	list, err := store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Config["url"] != ts.URL || list[0].Config["secret"] != "" ||
		list[0].Secrets["secret"].IsZero() {
		t.Errorf("settings: %+v", list)
	}
}
