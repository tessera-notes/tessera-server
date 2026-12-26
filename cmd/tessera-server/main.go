// Command tessera-server runs the Tessera sync server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tessera-notes/tessera-server/internal/api"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/store"
	"github.com/tessera-notes/tessera-server/internal/version"
)

func main() {
	// With no arguments it serves; otherwise it runs an admin command.
	if len(os.Args) > 1 {
		os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "tessera.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.EnsureSetupCode(log); err != nil {
		return err
	}
	disk := blobs.NewDisk(filepath.Join(cfg.DataDir, "blobs"))
	srv := &http.Server{
		Addr:    cfg.Addr,
		Handler: api.New(cfg, st, disk),
		// Blob transfers and the WebSocket replace the read and write
		// limits with their own.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Housekeeping runs now and daily; the database stays open until it
	// has stopped.
	hk, stopHK := context.WithCancel(ctx)
	hkDone := make(chan struct{})
	go func() {
		defer close(hkDone)
		housekeeping.Loop(hk, st, disk, cfg.Retention(), 24*time.Hour, log)
	}()
	defer func() { stopHK(); <-hkDone }()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("tessera-server listening", "addr", cfg.Addr, "version", version.Version)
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
