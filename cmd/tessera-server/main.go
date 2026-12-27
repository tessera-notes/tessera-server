// Command tessera-server runs the Tessera sync server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/api"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/lockfile"
	"github.com/tessera-notes/tessera-server/internal/store"
	"github.com/tessera-notes/tessera-server/internal/version"
)

func main() {
	// With no arguments it serves; otherwise it runs an admin command.
	if len(os.Args) > 1 {
		os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// run serves until ctx ends.
func run(ctx context.Context, log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.RetentionSeconds > 0 {
		log.Warn("TESSERA_RETENTION_SECONDS is a test-only setting: replaced versions are kept for seconds, not days", "seconds", cfg.RetentionSeconds)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	// Released last, after the database is closed.
	release, err := lockfile.Lock(filepath.Join(cfg.DataDir, lockfile.Server))
	if errors.Is(err, lockfile.ErrLocked) {
		return fmt.Errorf("another server is running on %s, or a restore is in progress", cfg.DataDir)
	}
	if err != nil {
		return err
	}
	defer release()
	st, err := store.Open(filepath.Join(cfg.DataDir, "tessera.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.EnsureSetupCode(log); err != nil {
		return err
	}
	disk := blobs.NewDisk(filepath.Join(cfg.DataDir, "blobs"))
	// Stopping the server cancels an admin's housekeeping run, so shutdown
	// does not wait for it.
	public, metricsHandler := api.NewWithMetrics(ctx, cfg, st, disk)
	srv := &http.Server{
		Handler: public,
		// Blob transfers and the WebSocket replace the read and write
		// limits with their own.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	// The public port is bound first, so the metrics can never take it.
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	errc := make(chan error, 2)
	if metricsHandler != nil {
		mln, err := net.Listen("tcp", cfg.Metrics)
		if err != nil {
			return fmt.Errorf("metrics listener: %w", err)
		}
		msrv := &http.Server{Handler: metricsHandler, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
		defer msrv.Close()
		go func() { errc <- msrv.Serve(mln) }()
		log.Info("metrics listening", "addr", mln.Addr().String())
	}
	// Housekeeping runs now and daily; the database stays open until it
	// has stopped.
	hk, stopHK := context.WithCancel(ctx)
	hkDone := make(chan struct{})
	go func() {
		defer close(hkDone)
		housekeeping.Loop(hk, st, disk, admin.New(st, admin.EnvOf(cfg)).Periods, 24*time.Hour, log)
	}()
	defer func() { stopHK(); <-hkDone }()
	go func() { errc <- srv.Serve(ln) }()
	log.Info("tessera-server listening", "addr", ln.Addr().String(), "version", version.Version)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
