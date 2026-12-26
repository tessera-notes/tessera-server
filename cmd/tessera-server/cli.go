package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

const usage = `usage:
  tessera-server                               serve
  tessera-server admin make-admin <email>      make an account an admin (and enable it)
  tessera-server admin reset-settings          clear the admin settings; the environment's apply
  tessera-server backup <path>                 copy the database to a new file
  tessera-server restore <path>                put a backup back and sign everyone out
`

// runCLI runs a command on the database in TESSERA_DATA_DIR and returns the
// exit code. Whoever has a shell on the machine is trusted. All but restore
// work while the server runs: SQLite in WAL mode lets both write.
func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 2 && (args[0] == "backup" || args[0] == "restore") {
		return runBackup(args[0], args[1], stdout, stderr)
	}
	if len(args) < 2 || args[0] != "admin" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := args[1]
	switch {
	case cmd == "make-admin" && len(args) == 3:
	case cmd == "reset-settings" && len(args) == 2:
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	path, ok := databasePath(cfg, stderr)
	if !ok {
		return 1
	}
	st, err := store.Open(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer st.Close()
	svc := admin.New(st, admin.Env{SignupMode: cfg.SignupMode, DefaultQuotaMB: cfg.DefaultQuotaMB})
	switch cmd {
	case "make-admin":
		email := strings.ToLower(strings.TrimSpace(args[2]))
		wasDisabled, err := svc.MakeAdmin(context.Background(), email)
		if errors.Is(err, admin.ErrNotFound) {
			fmt.Fprintf(stderr, "no account with the email %s\n", email)
			return 1
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s is now an admin.\n", email)
		if wasDisabled {
			fmt.Fprintf(stdout, "The account was disabled and is enabled again.\n")
		}
	case "reset-settings":
		keys, err := svc.ResetSettings()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "Cleared the admin settings %s; the environment's values apply again.\n", strings.Join(keys, " and "))
	}
	return 0
}

// databasePath is the existing database in the data folder.
func databasePath(cfg config.Config, stderr io.Writer) (string, bool) {
	path := filepath.Join(cfg.DataDir, "tessera.db")
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(stderr, "no database at %s (set TESSERA_DATA_DIR to the server's data folder)\n", path)
		return "", false
	}
	return path, true
}

func runBackup(cmd, file string, stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	switch cmd {
	case "backup":
		if _, ok := databasePath(cfg, stderr); !ok {
			return 1
		}
		// An interrupted backup is a failed one, which lifts its pause.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err = backup(ctx, cfg.DataDir, file); err == nil {
			fmt.Fprintf(stdout, "Backed up the database to %s.\nBlob deletion is paused for an hour: copy the blobs folder (%s) now.\n", file, filepath.Join(cfg.DataDir, "blobs"))
		}
	case "restore":
		// The data folder may be new: a restore onto a fresh machine.
		err = restore(cfg.DataDir, file, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s failed: %v\n", cmd, err)
		return 1
	}
	return 0
}
