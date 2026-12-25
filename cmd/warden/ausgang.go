package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/phischdev/pushwarden/internal/push"
)

// runProxy läuft als eigener Container mit Internet; Warden und Airlock selbst haben keines.
func runProxy(ctx context.Context, listen string) error {
	if listen == "" {
		return errors.New("WARDEN_LISTEN fehlt")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: push.NewProxy(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	slog.Info("Ausgang läuft", "adresse", ln.Addr().String())
	if err := srv.Serve(newLimitListener(ln, maxConns)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
