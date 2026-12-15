// Command polaris runs the Polaris identity service.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zibyn/polaris/internal/account"
	"github.com/zibyn/polaris/internal/channel"
	// Channel plugins and Provider types register themselves (ADR 0004).
	_ "github.com/zibyn/polaris/internal/channel/aliyun"
	_ "github.com/zibyn/polaris/internal/channel/smtp"
	_ "github.com/zibyn/polaris/internal/channel/webhook"
	"github.com/zibyn/polaris/internal/config"
	"github.com/zibyn/polaris/internal/crypt"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/login"
	"github.com/zibyn/polaris/internal/login/direct"
	"github.com/zibyn/polaris/internal/management"
	"github.com/zibyn/polaris/internal/metrics"
	"github.com/zibyn/polaris/internal/oidcstore"
	"github.com/zibyn/polaris/internal/otp"
	"github.com/zibyn/polaris/internal/passkey"
	"github.com/zibyn/polaris/internal/pow"
	"github.com/zibyn/polaris/internal/profile"
	"github.com/zibyn/polaris/internal/provider"
	_ "github.com/zibyn/polaris/internal/provider/apple"
	_ "github.com/zibyn/polaris/internal/provider/dingtalk"
	_ "github.com/zibyn/polaris/internal/provider/feishu"
	_ "github.com/zibyn/polaris/internal/provider/github"
	_ "github.com/zibyn/polaris/internal/provider/google"
	_ "github.com/zibyn/polaris/internal/provider/microsoft"
	_ "github.com/zibyn/polaris/internal/provider/oauth2"
	_ "github.com/zibyn/polaris/internal/provider/oidc"
	_ "github.com/zibyn/polaris/internal/provider/wecom"
	"github.com/zibyn/polaris/internal/server"
	"github.com/zibyn/polaris/internal/twofactor"
	"github.com/zibyn/polaris/internal/webhook"
	"github.com/zibyn/polaris/web"
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		err = healthcheck()
	} else {
		err = serve()
	}
	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func serve() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Version 1 until rotate-master-key (phase 2); features that store
	// secrets take the keyring from here.
	keyring, err := crypt.NewKeyring(1, map[byte][]byte{1: cfg.MasterKey})
	if err != nil {
		return err
	}

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	// Shared domain stores: built once here and injected into every service.
	keys := oidcstore.NewKeys(pool, keyring)
	if err := keys.Ensure(ctx); err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	ids := identity.New(pool, keyring)
	if token, err := ids.SetupToken(ctx); err != nil {
		return fmt.Errorf("setup token: %w", err)
	} else if token != "" {
		slog.Warn("no admin yet: open the setup page to create the owner", "url", cfg.Issuer+"/setup?token="+token)
	}
	channels := channel.NewStore(pool, keyring)
	twoFactor := twofactor.New(pool, keyring)
	codes := otp.New(pool, channels)
	providers := provider.NewStore(pool, keyring, ids)
	passkeys, err := passkey.New(pool, cfg.Issuer)
	if err != nil {
		return err
	}
	profiles := profile.New(pool, cfg.Issuer)
	oidc := oidcstore.New(pool, keyring)
	work, err := pow.New(ctx, pool)
	if err != nil {
		return err
	}
	auth, err := login.New(ctx, cfg.Issuer, login.Deps{
		Pool: pool, Keys: keys, OIDC: oidc, IDs: ids, TwoFactor: twoFactor,
		Codes: codes, PoW: work, Providers: providers, Passkeys: passkeys, Profiles: profiles,
	})
	if err != nil {
		return err
	}

	directSvc := direct.New(cfg.Issuer, direct.Deps{
		Pool: pool, Keys: keys, OIDC: oidc, Provider: auth.OIDCProvider(), IDs: ids, TwoFactor: twoFactor,
		Codes: codes, PoW: work, Providers: providers, Passkeys: passkeys, Profiles: profiles,
	})

	spa, err := webHandler(cfg.DevWebURL)
	if err != nil {
		return err
	}
	accountSvc := account.New(cfg.Issuer, account.Deps{
		Pool: pool, Keys: keys, IDs: ids, TwoFactor: twoFactor,
		Codes: codes, Providers: providers, Passkeys: passkeys, Profiles: profiles,
	})
	managementSvc := management.New(cfg.Issuer, management.Deps{
		Pool: pool, Keyring: keyring, Keys: keys, Channels: channels, TwoFactor: twoFactor,
		Providers: providers, Passkeys: passkeys, IDs: ids, Codes: codes, Profiles: profiles,
	})
	srv := &http.Server{
		Addr: cfg.Listen,
		Handler: server.New(pool.Ping, spa, cfg.TrustedProxies, auth.Register,
			directSvc.Register, managementSvc.Register, accountSvc.Register),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second, // fits a ~2 MB logo upload; no WriteTimeout
		IdleTimeout:       120 * time.Second,
	}
	servers := []*http.Server{srv}
	if cfg.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Handler(pool))
		m := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
		// Bound here so a port that is taken fails startup, not a goroutine.
		ln, err := net.Listen("tcp", cfg.MetricsListen)
		if err != nil {
			return fmt.Errorf("POLARIS_METRICS_LISTEN: %w", err)
		}
		servers = append(servers, m)
		slog.Info("metrics listening", "addr", cfg.MetricsListen)
		go func() {
			if err := m.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				slog.Error("metrics", "err", err)
			}
		}()
	}
	cleanupTasks = append(cleanupTasks, func(ctx context.Context, _ *pgxpool.Pool) error { return keys.RotateDue(ctx) })
	go runCleanup(ctx, pool)
	go webhook.New(pool, keyring, cfg.Issuer).Run(ctx)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, s := range servers {
			if err := s.Shutdown(shutdown); err != nil {
				slog.Error("shutdown", "err", err)
			}
		}
	}()
	slog.Info("listening", "addr", cfg.Listen, "issuer", cfg.Issuer)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-drained // in-flight requests finish before the pool closes
	return nil
}

// webHandler serves the embedded SPA, or in development proxies to a Vite
// dev server so the browser still talks to a single origin (HMR included).
func webHandler(devURL string) (http.Handler, error) {
	if devURL != "" {
		u, err := url.Parse(devURL)
		if err != nil {
			return nil, err
		}
		slog.Warn("proxying web UI to dev server", "url", devURL)
		return httputil.NewSingleHostReverseProxy(u), nil
	}
	dist, err := fs.Sub(web.Dist, "dist/client")
	if err != nil {
		return nil, err
	}
	return server.SPA(dist), nil
}

// cleanupTasks delete expired short-lived rows (codes, PoW, rate limits,
// grants). Each feature adds its own as its table lands.
var cleanupTasks = []func(context.Context, *pgxpool.Pool) error{
	oidcstore.DeleteExpired,
	login.DeleteOldSessions,
	otp.DeleteExpired,
	pow.DeleteExpired,
	passkey.DeleteExpired,
	management.DeleteOldAudit,
	identity.DeleteOldLoginFailures,
	identity.DeleteExpiredInvites,
}

// runCleanup runs cleanupTasks at startup, then once an hour, so replicas
// restarting more often than hourly still clean up and rotate keys.
func runCleanup(ctx context.Context, pool *pgxpool.Pool) {
	run := func() {
		for _, task := range cleanupTasks {
			if err := task(ctx, pool); err != nil {
				slog.Error("cleanup", "err", err)
			}
		}
	}
	run()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// healthcheck probes /healthz on the local listener; used by the container
// HEALTHCHECK since the distroless image has no curl.
func healthcheck() error {
	listen := os.Getenv("POLARIS_LISTEN")
	if listen == "" {
		listen = config.DefaultListen
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}
