package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/store"
)

func TestCLIMakeAdminAndResetSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	t.Setenv("TESSERA_SIGNUP_MODE", "invite")
	// The running server's connection stays open throughout.
	st, err := store.Open(filepath.Join(dir, "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i, email := range []string{"admin@example.com", "bob@example.com"} {
		if _, err := st.DB.Exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, is_admin, created, disabled)
			VALUES (?, ?, '', '', '', '', '', '', '', '', ?, 1, ?)`, email, email, i == 0, i == 1); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{"signup_mode": "closed", "default_quota_mb": "5", "server_secret_kept": "x"} {
		if err := st.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}

	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := runCLI(args, &out, &out)
		return code, out.String()
	}

	code, out := run("admin", "make-admin", " Bob@Example.com ")
	if code != 0 || !strings.Contains(out, "bob@example.com") {
		t.Fatalf("make-admin: %d %q", code, out)
	}
	var isAdmin, disabled bool
	if err := st.DB.QueryRow(`SELECT is_admin, disabled FROM users WHERE email = 'bob@example.com'`).Scan(&isAdmin, &disabled); err != nil || !isAdmin || disabled {
		t.Fatalf("bob: admin %v disabled %v %v", isAdmin, disabled, err)
	}
	if code, out := run("admin", "make-admin", "nobody@example.com"); code == 0 || !strings.Contains(out, "nobody@example.com") {
		t.Fatalf("unknown email: %d %q", code, out)
	}

	code, out = run("admin", "reset-settings")
	if code != 0 || !strings.Contains(out, "signup_mode") || !strings.Contains(out, "default_quota_mb") {
		t.Fatalf("reset-settings: %d %q", code, out)
	}
	got, err := admin.New(st, admin.Env{SignupMode: "invite"}).Settings()
	if err != nil || got.SignupMode.Value != "invite" || got.SignupMode.Source != "env" || got.DefaultQuotaMB.Source != "env" {
		t.Fatalf("settings after reset: %+v %v", got, err)
	}
	if v, _ := st.Setting("server_secret_kept"); v != "x" {
		t.Fatal("reset-settings removed another setting")
	}

	for _, args := range [][]string{{"admin"}, {"admin", "make-admin"}, {"admin", "nonsense"}, {"nonsense"}} {
		if code, out := run(args...); code != 2 || !strings.Contains(out, "usage") {
			t.Fatalf("%v: %d %q", args, code, out)
		}
	}
}

func TestCLIRefusesAMissingDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "none")
	t.Setenv("TESSERA_DATA_DIR", dir)
	var out bytes.Buffer
	if code := runCLI([]string{"admin", "reset-settings"}, &out, &out); code != 1 || !strings.Contains(out.String(), "no database") {
		t.Fatalf("missing database: %d %q", code, out.String())
	}
}
