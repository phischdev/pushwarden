// Warden announces waiting Airlock requests by web push and approves them after a passkey check.
//
//	warden          runs the service
//	warden code     prints a one-time code for adding a passkey
//	warden egress   runs the way out to the push services (WARDEN_LISTEN)
//
// The setup commands render, env, token and tools are in setup.go.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/watch"
	"github.com/phischdev/pushwarden/internal/web"
)

const (
	pollEvery  = 2 * time.Second
	sweepEvery = 5 * time.Second
	pruneEvery = 24 * time.Hour
	// Slightly above the limits of the single routes, so that their own message comes first.
	maxBody = 128 << 10
	// Docker waits 10 s before it kills the process.
	shutdownTimeout = 5 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "warden:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, env func(string) string, out io.Writer) error {
	switch {
	case len(args) == 0:
		cfg, err := loadConfig(env)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", cfg.listen)
		if err != nil {
			return err
		}
		return serve(ctx, cfg, ln)
	case len(args) == 1 && (args[0] == "egress" || args[0] == "ausgang"): // ausgang is the old name, still used by setups
		return runProxy(ctx, env("WARDEN_LISTEN"))
	case len(args) == 1 && args[0] == "code":
		return printCode(ctx, env("WARDEN_DB"), out)
	case len(args) >= 1 && (args[0] == "render" || args[0] == "env" || args[0] == "token" || args[0] == "tools"):
		return setupCommand(ctx, args, env, out)
	}
	return errors.New("usage: warden | warden code | warden egress | warden render | warden env | warden token <client> | warden tools <server>")
}

func printCode(ctx context.Context, db string, out io.Writer) error {
	if db == "" {
		return errors.New("WARDEN_DB is missing")
	}
	// Do not create the file here: it could end up with another owner than the service.
	if _, err := os.Stat(db); err != nil {
		return errors.New("database not found, start the service first")
	}
	st, err := store.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()
	code, err := web.IssueCode(ctx, st, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, code)
	return err
}

func serve(ctx context.Context, cfg config, ln net.Listener) error {
	defer ln.Close()
	st, err := store.Open(cfg.db)
	if err != nil {
		return err
	}
	defer st.Close()
	wa, err := webauthn.New(&webauthn.Config{RPID: cfg.rpID, RPDisplayName: "Warden", RPOrigins: []string{cfg.origin}})
	if err != nil {
		return err
	}
	// A transport of its own, without a proxy from the environment: the secret would go there.
	al := airlock.New(cfg.airlockURL, cfg.airlockSecret, &http.Client{Transport: &http.Transport{IdleConnTimeout: 90 * time.Second}})
	dec, err := decide.New(st, al, wa, cfg.decide)
	if err != nil {
		return err
	}
	pcfg := push.Config{Subject: cfg.vapidSubject}
	if cfg.pushProxy != nil {
		pcfg.HTTP = push.ProxyClient(cfg.pushProxy)
	}
	pusher, err := push.New(ctx, st, al, dec, pcfg)
	if err != nil {
		return err
	}
	// Before the first request: later there are running approvals, which Recover would wrongly mark as unclear.
	if err := dec.Recover(ctx); err != nil {
		return err
	}
	events := web.NewEvents()
	kick := make(chan struct{}, 1)
	auth := web.NewAuth(st, wa, web.AuthConfig{Origin: cfg.origin, OnSessionEnd: func(id string) {
		pusher.Forget(id)
		events.EndSession(id)
	}})
	app := web.NewApp(web.AppConfig{Auth: auth, Store: st, Airlock: al, Decider: dec, Pusher: pusher,
		Events: events, HookToken: cfg.hookToken, Kick: kick})
	srv := newServer(app.Handler())
	// Shutdown waits for open connections, and those of the page never end on their own.
	srv.RegisterOnShutdown(events.Close)

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(func() { pusher.Run(ctx) })
	wg.Go(func() {
		watch.Run(ctx, events.Watch(al), pollEvery, kick, func(reqs []airlock.Request) {
			ids := make([]string, len(reqs))
			for i, r := range reqs {
				ids[i] = r.ID
			}
			pusher.NotifyNew(ctx, ids)
		}, func(up bool) {
			if up {
				slog.Info("Airlock reachable")
			} else {
				slog.Warn("Airlock not reachable")
			}
		})
	})

	wg.Go(func() { maintain(ctx, st, dec) })

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(newLimitListener(ln, maxConns)) }()
	slog.Info("Warden running", "address", ln.Addr().String())
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	slog.Info("Warden shutting down")
	cancel()
	sctx, done := context.WithTimeout(context.Background(), shutdownTimeout)
	defer done()
	if err := srv.Shutdown(sctx); err != nil {
		srv.Close()
	}
	return nil
}

// maintain revokes grants that appear late during an emergency stop, and cleans up once a day.
func maintain(ctx context.Context, st *store.Store, dec *decide.Decider) {
	sweep, prune := time.NewTicker(sweepEvery), time.NewTicker(pruneEvery)
	defer sweep.Stop()
	defer prune.Stop()
	doSweep := func() {
		if err := dec.SweepHalted(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("emergency stop: not all grants revoked, will try again", "error", err)
		}
	}
	doPrune := func() {
		if err := st.Prune(ctx, time.Now()); err != nil && ctx.Err() == nil {
			slog.Error("cleanup failed", "error", err)
		}
	}
	doPrune()
	doSweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			doSweep()
		case <-prune.C:
			doPrune()
		}
	}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           http.MaxBytesHandler(h, maxBody),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// The emergency stop may take up to 30 s.
		WriteTimeout:   60 * time.Second,
		IdleTimeout:    90 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}
