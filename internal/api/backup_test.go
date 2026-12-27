package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/lockfile"
	"github.com/tessera-notes/tessera-server/internal/store"
)

const testBackupToken = "0123456789abcdefghijklmnopqrstuvwxyz"

func withBackupToken(c *config.Config) { c.BackupToken = testBackupToken }

func TestBackupCopyNeedsToken(t *testing.T) {
	routes := []string{"/admin/backup-copy", "/admin/backup-status"}
	body := map[string]any{"kind": "backup", "ok": true, "at": store.Now()}

	off := newTestServer(t)
	a := off.signup("admin@example.com")
	for _, path := range routes {
		for _, token := range []string{"", testBackupToken, a.token} {
			if r := off.do("POST", path, token, body); r.status != 404 {
				t.Errorf("off, %s: %d %s", path, r.status, r.raw)
			}
		}
	}

	s := newTestServer(t, withBackupToken)
	admin := s.signup("admin@example.com")
	for _, path := range routes {
		// Not even an admin's session opens them.
		for _, token := range []string{"", "wrong", testBackupToken[1:], testBackupToken + "x", admin.token} {
			if r := s.do("POST", path, token, body); r.status != 401 {
				t.Errorf("%s with %q: %d %s", path, token, r.status, r.raw)
			}
		}
		// The token without the Bearer scheme is not accepted either.
		req, _ := http.NewRequest("POST", s.URL+"/api/v1"+path, nil)
		req.Header.Set("Authorization", testBackupToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("%s without Bearer: %d", path, res.StatusCode)
		}
		// Browsers get no leave to call them from another origin.
		req, _ = http.NewRequest("OPTIONS", s.URL+"/api/v1"+path, nil)
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
		res, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode < 400 || res.Header.Get("Access-Control-Allow-Origin") != "" || res.Header.Get("Access-Control-Allow-Headers") != "" {
			t.Errorf("preflight of %s: %d %v", path, res.StatusCode, res.Header)
		}
	}
	if _, err := os.Stat(filepath.Join(s.dataDir, "backup")); !os.IsNotExist(err) {
		t.Error("a refused request made a backup folder")
	}
	// The token is not a session.
	if r := s.do("GET", "/admin/stats", testBackupToken, nil); r.status != 401 {
		t.Errorf("stats with the backup token: %d", r.status)
	}
}

func TestBackupCopyIsConsistent(t *testing.T) {
	s := newTestServer(t, withBackupToken)
	s.signup("admin@example.com")
	dir := filepath.Join(s.dataDir, "backup")
	run := func() string {
		t.Helper()
		r := s.do("POST", "/admin/backup-copy", testBackupToken, nil)
		if r.status != 200 {
			t.Fatalf("backup-copy: %d %s", r.status, r.raw)
		}
		name, _ := r.body["file"].(string)
		if !strings.HasPrefix(name, "tessera-") || !strings.HasSuffix(name, ".db") || name != filepath.Base(name) {
			t.Fatalf("file: %s", r.raw)
		}
		return name
	}
	before := time.Now().Unix()
	first := run()
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("backup folder: %v %v", fi, err)
	}
	s.signup("b@example.com")
	// Left behind by a backup that was killed.
	if err := os.WriteFile(filepath.Join(dir, ".tessera-backup-123"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := run()
	if second == first {
		t.Fatal("the same name twice")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != second {
		t.Fatalf("only the newest copy stays: %v %v", entries, err)
	}
	cp := filepath.Join(dir, second)
	if err := store.Check(cp); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(cp); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the copy holds secrets: %v %v", fi.Mode(), err)
	}
	opened, err := store.Open(cp)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if n, err := opened.UserCount(); err != nil || n != 2 {
		t.Fatalf("users in the copy: %d %v", n, err)
	}
	v, err := s.store.Setting("blob_deletes_paused_until")
	if err != nil || v < strconv.FormatInt(before+3600, 10) || v > strconv.FormatInt(time.Now().Unix()+3600, 10) {
		t.Fatalf("pause: %q %v", v, err)
	}

	// While another backup runs, nothing is touched.
	release, err := lockfile.Lock(filepath.Join(s.dataDir, lockfile.Backup))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if r := s.do("POST", "/admin/backup-copy", testBackupToken, nil); r.status != 409 || r.body["error"] != "backup_running" {
		t.Fatalf("while locked: %d %s", r.status, r.raw)
	}
	if _, err := os.Stat(cp); err != nil {
		t.Fatal(err)
	}
}

func TestBackupStatusStaleness(t *testing.T) {
	s := newTestServer(t, withBackupToken)
	admin := s.signup("admin@example.com")
	backup := func() map[string]any {
		t.Helper()
		r := s.do("GET", "/admin/stats", admin.token, nil)
		b, ok := r.body["backup"].(map[string]any)
		if r.status != 200 || !ok {
			t.Fatalf("stats: %d %s", r.status, r.raw)
		}
		return b
	}
	report := func(kind string, ok bool, age time.Duration) {
		t.Helper()
		r := s.do("POST", "/admin/backup-status", testBackupToken, map[string]any{
			"kind": kind, "ok": ok, "at": time.Now().Add(-age).UnixMilli(), "bytes": 42, "snapshot": "abc", "error": "",
		})
		if r.status != 204 {
			t.Fatalf("report: %d %s", r.status, r.raw)
		}
	}
	want := func(warning any) {
		t.Helper()
		if got := backup()["warning"]; got != warning {
			t.Fatalf("warning: %v, want %v", got, warning)
		}
	}

	if b := backup(); b["warning"] != "none" || b["lastBackup"] != nil || b["lastDrill"] != nil {
		t.Fatalf("before any report: %v", b)
	}
	// A drill is not a backup.
	report("drill", true, 0)
	want("none")
	report("drill", false, 0)
	want("none")
	report("drill", true, 0)
	report("backup", true, 47*time.Hour)
	want(nil)
	report("backup", true, 49*time.Hour)
	want("stale")
	report("backup", false, 0)
	want("failed")
	report("backup", false, 100*time.Hour)
	want("failed")
	report("backup", true, 0)
	want(nil)
	// A backup that may not restore is warned of too, after a failed
	// backup and before a silent one.
	report("drill", false, 0)
	want("drill_failed")
	report("backup", true, 49*time.Hour)
	want("drill_failed")
	report("backup", false, 0)
	want("failed")
	report("backup", true, 0)
	want("drill_failed")
	report("drill", true, 0)
	want(nil)
	last := backup()["lastBackup"].(map[string]any)
	if last["ok"] != true || last["bytes"] != float64(42) || last["snapshot"] != "abc" || last["error"] != "" || last["at"].(float64) <= 0 {
		t.Fatalf("lastBackup: %v", last)
	}
	if d := backup()["lastDrill"].(map[string]any); d["ok"] != true {
		t.Fatalf("lastDrill: %v", d)
	}

	// A clock ahead of the server's cannot keep a silent backup from
	// looking stale.
	report("backup", true, -1000*time.Hour)
	if at := backup()["lastBackup"].(map[string]any)["at"].(float64); int64(at) > time.Now().UnixMilli() {
		t.Fatalf("a time in the future was kept: %v", at)
	}

	for _, bad := range []map[string]any{
		{},
		{"kind": "other", "ok": true, "at": 1},
		{"kind": "backup", "at": 1},
		{"kind": "backup", "ok": true},
		{"kind": "backup", "ok": true, "at": -1},
		{"kind": "backup", "ok": true, "at": 1, "bytes": -1},
		{"kind": "backup", "ok": true, "at": 1, "snapshot": strings.Repeat("a", 201)},
		{"kind": "backup", "ok": false, "at": 1, "error": strings.Repeat("a", 2001)},
	} {
		if r := s.do("POST", "/admin/backup-status", testBackupToken, bad); r.status != 400 {
			t.Errorf("%v: %d %s", bad, r.status, r.raw)
		}
	}
}
