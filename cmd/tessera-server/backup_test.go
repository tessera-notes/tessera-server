package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/backup"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// logBuf collects the running server's log lines.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// addr returns the address logged with msg, or "".
func (l *logBuf) addr(msg string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range strings.Split(l.buf.String(), "\n") {
		var e struct{ Msg, Addr string }
		if json.Unmarshal([]byte(line), &e) == nil && e.Msg == msg {
			return e.Addr
		}
	}
	return ""
}

// startServer serves dir on a free port until stop is called.
func startServer(t *testing.T, dir string) (url, metricsURL string, stop func()) {
	t.Helper()
	t.Setenv("TESSERA_DATA_DIR", dir)
	t.Setenv("TESSERA_ADDR", "127.0.0.1:0")
	logs := &logBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, slog.New(slog.NewJSONHandler(logs, nil))) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(stop)
	for i := 0; i < 500; i++ {
		if a := logs.addr("tessera-server listening"); a != "" {
			if m := logs.addr("metrics listening"); m != "" {
				metricsURL = "http://" + m
			}
			return "http://" + a, metricsURL, stop
		}
		select {
		case err := <-done:
			t.Fatal("server stopped: ", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("server did not start")
	return
}

func cli(args ...string) (int, string) {
	var out bytes.Buffer
	code := runCLI(args, &out, &out)
	return code, out.String()
}

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func exec(t *testing.T, st *store.Store, query string, args ...any) {
	t.Helper()
	if _, err := st.DB.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, st *store.Store, query string) int {
	t.Helper()
	var n int
	if err := st.DB.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func addUser(t *testing.T, st *store.Store, id string) {
	t.Helper()
	exec(t, st, `INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created)
		VALUES (?, ?, '', '', '', '', '', '', '', '', 1)`, id, id+"@example.com")
}

// copyFile copies a file, so a check does not change the original.
func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

const pauseKey = "blob_deletes_paused_until"

func TestBackupConsistentWhileServing(t *testing.T) {
	dir := t.TempDir()
	startServer(t, dir)
	live := openStore(t, filepath.Join(dir, "tessera.db"))
	// Enough data that the copy takes a while.
	exec(t, live, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4000)
		INSERT INTO settings (key, value) SELECT 'fill' || i, hex(randomblob(4096)) FROM n`)

	// Each transaction writes a pair, which a consistent copy holds whole.
	var writes atomic.Int64
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-quit:
				return
			default:
			}
			tx, err := live.DB.Begin()
			if err != nil {
				t.Error(err)
				return
			}
			for _, side := range []string{"a", "b"} {
				if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES (?, 'x')`, fmt.Sprintf("pair-%s-%d", side, i)); err != nil {
					t.Error(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Error(err)
				return
			}
			writes.Add(1)
			time.Sleep(time.Millisecond)
		}
	}()
	for writes.Load() < 5 {
		time.Sleep(time.Millisecond)
	}
	dest := filepath.Join(t.TempDir(), "with space #1?.db")
	before := writes.Load()
	started := time.Now().Unix()
	code, out := cli("backup", dest)
	during := writes.Load() - before
	close(quit)
	<-done
	if code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	if during == 0 {
		t.Fatal("nothing was written during the backup")
	}
	if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the copy holds secrets: %v %v", fi.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 1 {
		t.Fatalf("leftovers beside the copy: %v", entries)
	}
	other := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, dest, other)
	cp := openStore(t, other)
	var check string
	if err := cp.DB.QueryRow(`PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity: %q %v", check, err)
	}
	a := count(t, cp, `SELECT COUNT(*) FROM settings WHERE key LIKE 'pair-a-%'`)
	b := count(t, cp, `SELECT COUNT(*) FROM settings WHERE key LIKE 'pair-b-%'`)
	if a != b || a == 0 {
		t.Fatalf("torn pairs in the copy: %d and %d", a, b)
	}
	// The pause was in place when the copy was taken, and stays for an hour
	// after the backup, while the blobs folder is copied.
	v, err := cp.Setting(pauseKey)
	var until int64
	fmt.Sscan(v, &until)
	if err != nil || until < started+3590 || until > started+3700 {
		t.Fatalf("pause during the backup: %q %v", v, err)
	}
	v, err = live.Setting(pauseKey)
	var after int64
	fmt.Sscan(v, &after)
	if err != nil || after < until || after > time.Now().Unix()+3600 {
		t.Fatalf("pause after the backup: %q %v", v, err)
	}
	if !strings.Contains(out, "paused for an hour") {
		t.Fatalf("output: %s", out)
	}

	// An existing file is never overwritten.
	was, _ := os.ReadFile(dest)
	if code, out := cli("backup", dest); code != 1 || !strings.Contains(out, "exists") {
		t.Fatalf("overwrite: %d %s", code, out)
	}
	if now, _ := os.ReadFile(dest); !bytes.Equal(was, now) {
		t.Fatal("the earlier backup changed")
	}
	// A failure leaves the pause of the backup before it.
	if code, out := cli("backup", filepath.Join(dir, "missing", "x.db")); code != 1 || out == "" {
		t.Fatalf("missing folder: %d %s", code, out)
	}
	if v, _ := live.Setting(pauseKey); v != fmt.Sprint(after) {
		t.Fatalf("a failed backup changed the earlier pause to %q", v)
	}
	for _, args := range [][]string{{"backup"}, {"backup", "a", "b"}, {"restore"}} {
		if code, out := cli(args...); code != 2 || !strings.Contains(out, "usage") {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
}

func TestFailedBackupKeepsAnEarlierPause(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	st := openStore(t, filepath.Join(dir, "tessera.db"))
	// Another backup's pause, still running.
	earlier := fmt.Sprint(time.Now().Add(40 * time.Minute).Unix())
	if err := st.SetSetting(pauseKey, earlier); err != nil {
		t.Fatal(err)
	}
	if code, out := cli("backup", filepath.Join(dir, "missing", "x.db")); code != 1 || out == "" {
		t.Fatalf("missing folder: %d %s", code, out)
	}
	if v, _ := st.Setting(pauseKey); v != earlier {
		t.Fatalf("the earlier pause became %q, want %q", v, earlier)
	}
	// Without an earlier pause, a failure leaves none.
	exec(t, st, `DELETE FROM settings WHERE key = ?`, pauseKey)
	if code, out := cli("backup", filepath.Join(dir, "missing", "x.db")); code != 1 || out == "" {
		t.Fatalf("missing folder: %d %s", code, out)
	}
	if v, _ := st.Setting(pauseKey); v != "" {
		t.Fatalf("a failed backup left the pause %q", v)
	}
}

func TestRestoreSignsEveryoneOut(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	db := filepath.Join(dir, "tessera.db")
	st := openStore(t, db)
	addUser(t, st, "alice")
	exec(t, st, `INSERT INTO devices (id, user_id, name, platform, created, last_seen) VALUES ('d', 'alice', 'n', 'linux', 1, 1)`)
	exec(t, st, `INSERT INTO sessions (token_hash, user_id, device_id, created, last_seen) VALUES ('t', 'alice', 'd', 1, 1)`)
	exec(t, st, `INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES ('r', 'alice', 9999999999999)`)
	backup := filepath.Join(t.TempDir(), "backup.db")
	if code, out := cli("backup", backup); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	addUser(t, st, "later")
	st.Close()
	was, _ := os.ReadFile(backup)

	code, out := cli("restore", backup)
	if code != 0 || !strings.Contains(out, "blobs") {
		t.Fatalf("restore: %d %s", code, out)
	}
	if now, _ := os.ReadFile(backup); !bytes.Equal(was, now) {
		t.Fatal("restore changed the backup file")
	}
	got := openStore(t, db)
	for _, table := range []string{"sessions", "devices", "reset_tokens"} {
		if n := count(t, got, `SELECT COUNT(*) FROM `+table); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if v, _ := got.Setting(pauseKey); v != "" {
		t.Error("the backup's pause survived the restore")
	}
	if n := count(t, got, `SELECT COUNT(*) FROM users`); n != 1 {
		t.Errorf("users after restore: %d", n)
	}
	got.Close()
	old := openStore(t, db+".before-restore")
	if n := count(t, old, `SELECT COUNT(*) FROM users`); n != 2 {
		t.Errorf("users kept in the old database: %d", n)
	}
	old.Close()

	// A second restore would lose the kept database.
	if code, out := cli("restore", backup); code != 1 || !strings.Contains(out, "before-restore") {
		t.Fatalf("second restore: %d %s", code, out)
	}
}

// Words confirmed before the backup may have been replaced since, and the
// restored server takes only the backup's words: everyone is asked to type
// them again.
func TestRestoreAsksEveryoneToConfirmTheirRecoveryWords(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	db := filepath.Join(dir, "tessera.db")
	st := openStore(t, db)
	addUser(t, st, "alice")
	addUser(t, st, "bob")
	exec(t, st, `UPDATE users SET recovery_confirmed_at = 5`)
	backup := filepath.Join(t.TempDir(), "backup.db")
	if code, out := cli("backup", backup); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	st.Close()
	if code, out := cli("restore", backup); code != 0 {
		t.Fatalf("restore: %d %s", code, out)
	}
	got := openStore(t, db)
	defer got.Close()
	if n := count(t, got, `SELECT COUNT(*) FROM users WHERE recovery_confirmed_at IS NOT NULL`); n != 0 {
		t.Errorf("%d users still have their recovery words confirmed", n)
	}
	if n := count(t, got, `SELECT COUNT(*) FROM users`); n != 2 {
		t.Errorf("users after restore: %d", n)
	}
}

func TestRestoreStartsANewGeneration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	db := filepath.Join(dir, "tessera.db")
	st := openStore(t, db)
	addUser(t, st, "alice")
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('va', 'alice', '', 7, 1), ('vb', 'alice', '', 0, 1)`)
	before, _ := st.Setting("server_generation")
	if before == "" {
		t.Fatal("no generation before the backup")
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	if code, out := cli("backup", backup); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	// Changes after the backup, and a vault made after it.
	exec(t, st, `UPDATE vaults SET head_seq = 12 WHERE id = 'va'`)
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('vc', 'alice', '', 3, 1)`)
	st.Close()

	if code, out := cli("restore", backup); code != 0 {
		t.Fatalf("restore: %d %s", code, out)
	}
	got := openStore(t, db)
	after, _ := got.Setting("server_generation")
	if after == "" || after == before {
		t.Fatalf("generation after the restore: %q (was %q)", after, before)
	}
	heads := map[string]int64{}
	rows, err := got.DB.Query(`SELECT vault_id, head_seq FROM restore_heads WHERE restore_seq = (SELECT MAX(seq) FROM restores)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var v string
		var h int64
		if err := rows.Scan(&v, &h); err != nil {
			t.Fatal(err)
		}
		heads[v] = h
	}
	rows.Close()
	if len(heads) != 2 || heads["va"] != 7 || heads["vb"] != 0 {
		t.Fatalf("restored heads: %v", heads)
	}
}

func TestRestoreKeepsHistory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	db := filepath.Join(dir, "tessera.db")
	st := openStore(t, db)
	addUser(t, st, "alice")
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('va', 'alice', '', 7, 1)`)
	first, _ := st.Setting("server_generation")
	st.Close()
	restoreFrom := func() {
		t.Helper()
		file := filepath.Join(t.TempDir(), "backup.db")
		if code, out := cli("backup", file); code != 0 {
			t.Fatalf("backup: %d %s", code, out)
		}
		if code, out := cli("restore", file); code != 0 {
			t.Fatalf("restore: %d %s", code, out)
		}
		backup.RemoveDatabase(db + ".before-restore")
	}
	restoreFrom()
	st = openStore(t, db)
	exec(t, st, `UPDATE vaults SET head_seq = 9 WHERE id = 'va'`)
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('vb', 'alice', '', 2, 1)`)
	st.Close()
	restoreFrom()

	got := openStore(t, db)
	current, _ := got.Setting("server_generation")
	rows, err := got.DB.Query(`SELECT r.seq, r.generation, r.at, h.vault_id, h.head_seq FROM restores r JOIN restore_heads h ON h.restore_seq = r.seq ORDER BY r.seq, h.vault_id`)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	gens := map[int64]string{}
	for rows.Next() {
		var seq, at, head int64
		var gen, vault string
		if err := rows.Scan(&seq, &gen, &at, &vault, &head); err != nil {
			t.Fatal(err)
		}
		if at <= 0 {
			t.Fatalf("restore %d has no time", seq)
		}
		gens[seq] = gen
		lines = append(lines, fmt.Sprintf("%d %s=%d", seq, vault, head))
	}
	rows.Close()
	if fmt.Sprint(lines) != "[1 va=7 2 va=9 2 vb=2]" {
		t.Fatalf("restore heads: %v", lines)
	}
	if len(gens) != 2 || gens[1] == first || gens[2] == gens[1] || gens[2] != current || gens[1] == "" {
		t.Fatalf("generations: first %q, restores %v, now %q", first, gens, current)
	}
}

func TestRestoreKeepsAnUncheckpointedDatabase(t *testing.T) {
	// A server that was killed leaves its latest writes in the WAL file.
	src := t.TempDir()
	st := openStore(t, filepath.Join(src, "tessera.db"))
	backup := filepath.Join(t.TempDir(), "backup.db")
	t.Setenv("TESSERA_DATA_DIR", src)
	if code, out := cli("backup", backup); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	addUser(t, st, "walonly")
	dir := t.TempDir()
	db := filepath.Join(dir, "tessera.db")
	copyFile(t, filepath.Join(src, "tessera.db"), db)
	copyFile(t, filepath.Join(src, "tessera.db-wal"), db+"-wal")
	t.Setenv("TESSERA_DATA_DIR", dir)

	if code, out := cli("restore", backup); code != 0 {
		t.Fatalf("restore: %d %s", code, out)
	}
	got := openStore(t, db)
	if n := count(t, got, `SELECT COUNT(*) FROM users`); n != 0 {
		t.Fatalf("the old WAL reached the restored database: %d users", n)
	}
	old := openStore(t, db+".before-restore")
	if n := count(t, old, `SELECT COUNT(*) FROM users`); n != 1 {
		t.Fatalf("the old database lost its WAL: %d users", n)
	}
}

func TestRestoreRefusesBadFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	db := filepath.Join(dir, "tessera.db")
	st := openStore(t, db)
	addUser(t, st, "alice")
	tmp := t.TempDir()
	good := filepath.Join(tmp, "good.db")
	if code, out := cli("backup", good); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	st.Close()

	newer := filepath.Join(tmp, "newer.db")
	copyFile(t, good, newer)
	n := openStore(t, newer)
	exec(t, n, `INSERT INTO schema_migrations (name) VALUES ('999_future.sql')`)
	n.Close()
	junk := filepath.Join(tmp, "junk.db")
	if err := os.WriteFile(junk, []byte("not a database, however long this line may be"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(tmp, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A database copied by hand while in use keeps writes beside it.
	half := filepath.Join(tmp, "half.db")
	copyFile(t, good, half)
	copyFile(t, good, half+"-wal")

	was, _ := os.ReadFile(db)
	for _, path := range []string{newer, junk, empty, half, filepath.Join(tmp, "absent.db")} {
		if code, out := cli("restore", path); code != 1 || out == "" {
			t.Errorf("%s: %d %s", filepath.Base(path), code, out)
		}
	}
	if now, _ := os.ReadFile(db); !bytes.Equal(was, now) {
		t.Fatal("a refused restore changed the database")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "restor") {
			t.Errorf("a refused restore left %s", e.Name())
		}
	}
}

func TestRestoreRefusedWhileRunning(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup.db")
	_, _, stop := startServer(t, dir)
	if code, out := cli("backup", backup); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	if code, out := cli("restore", backup); code != 1 || !strings.Contains(out, "running") {
		t.Fatalf("restore while serving: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "tessera.db.before-restore")); !os.IsNotExist(err) {
		t.Fatal("the database was moved")
	}
	// Nor may a second server use the folder.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("a second server started")
	}
	stop()
	if code, out := cli("restore", backup); code != 0 {
		t.Fatalf("restore after stopping: %d %s", code, out)
	}
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestMetricsOffByDefault(t *testing.T) {
	t.Setenv("TESSERA_METRICS", "")
	cfg, err := config.Load()
	if err != nil || cfg.Metrics != "" {
		t.Fatalf("default: %q %v", cfg.Metrics, err)
	}
	url, metricsURL, stop := startServer(t, t.TempDir())
	if metricsURL != "" {
		t.Fatal("a metrics listener started")
	}
	if code, _ := get(t, url+"/metrics"); code != 404 {
		t.Fatalf("public /metrics: %d", code)
	}
	stop()

	t.Setenv("TESSERA_METRICS", "127.0.0.1:0")
	url, metricsURL, _ = startServer(t, t.TempDir())
	if metricsURL == "" || metricsURL == url {
		t.Fatalf("metrics listener: %q", metricsURL)
	}
	if code, _ := get(t, url+"/metrics"); code != 404 {
		t.Fatalf("public /metrics with metrics on: %d", code)
	}
	get(t, url+"/api/v1/health")
	get(t, url+"/api/v1/vaults/SECRETVAULT/keys")
	code, out := get(t, metricsURL+"/metrics")
	if code != 200 || strings.Contains(out, "SECRET") {
		t.Fatalf("metrics: %d %s", code, out)
	}
	for _, want := range []string{
		`tessera_http_requests_total{route="GET /api/v1/health",code="200"} 1`,
		`tessera_http_requests_total{route="GET /api/v1/vaults/{id}/keys",code="401"} 1`,
		"tessera_ws_connections 0\n",
		"tessera_stored_bytes 0\n",
		"tessera_housekeeping_last_run_timestamp_seconds ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if code, _ := get(t, metricsURL+"/api/v1/health"); code != 404 {
		t.Error("the metrics listener serves the API")
	}
}

func TestConfigRejectsABadMetricsAddress(t *testing.T) {
	t.Setenv("TESSERA_METRICS", "9090")
	if _, err := config.Load(); err == nil {
		t.Fatal("accepted an address without a port")
	}
}

// tree is every file under dir with its contents.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRestoreCheckOnlyChangesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TESSERA_DATA_DIR", dir)
	st := openStore(t, filepath.Join(dir, "tessera.db"))
	addUser(t, st, "alice")
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('va', 'alice', '', 3, 1)`)
	exec(t, st, `INSERT INTO sessions (token_hash, user_id, device_id, created, last_seen) SELECT 't', 'alice', 'd', 1, 1 WHERE 0`)
	for seq, blob := range []any{"blob-b", "blob-a", "blob-b", nil} {
		exec(t, st, `INSERT INTO changes (vault_id, seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, device_id, user_id, membership_version, signature, time)
			VALUES ('va', ?, 'f', ?, 0, 1, 0, '', ?, 'd', 'alice', 1, '', 1)`, seq+1, seq+1, blob)
	}
	// The same blob id in another vault is another file.
	exec(t, st, `INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('vb', 'alice', '', 1, 1)`)
	exec(t, st, `INSERT INTO changes (vault_id, seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, device_id, user_id, membership_version, signature, time)
		VALUES ('vb', 1, 'f', 1, 0, 1, 0, '', 'blob-a', 'd', 'alice', 1, '', 1)`)
	// Uploaded but referenced by no change.
	exec(t, st, `INSERT INTO blobs (vault_id, id, size, created) VALUES ('va', 'blob-unused', 1, 1)`)
	src := t.TempDir()
	backupFile := filepath.Join(src, "backup.db")
	if code, out := cli("backup", backupFile); code != 0 {
		t.Fatalf("backup: %d %s", code, out)
	}
	st.Close()
	was, wasData := tree(t, src), tree(t, dir)

	// It needs no data folder.
	t.Setenv("TESSERA_DATA_DIR", filepath.Join(t.TempDir(), "absent"))
	list := filepath.Join(t.TempDir(), "blobs.txt")
	code, out := cli("restore", "--check-only", backupFile, "--blobs-list", list)
	if code != 0 {
		t.Fatalf("check: %d %s", code, out)
	}
	if b, err := os.ReadFile(list); err != nil || string(b) != "va/blob-a\nva/blob-b\nvb/blob-a\n" {
		t.Fatalf("blobs list: %q %v", b, err)
	}
	if code, out := cli("restore", "--check-only", backupFile); code != 0 {
		t.Fatalf("check without a list: %d %s", code, out)
	}
	t.Setenv("TESSERA_DATA_DIR", dir)
	if code, out := cli("restore", "--check-only", backupFile); code != 0 {
		t.Fatalf("check beside a data folder: %d %s", code, out)
	}
	if !maps.Equal(tree(t, src), was) || !maps.Equal(tree(t, dir), wasData) {
		t.Fatal("a check changed files")
	}

	// The list never replaces a file.
	for _, path := range []string{list, backupFile, filepath.Join(dir, "tessera.db")} {
		if code, out := cli("restore", "--check-only", backupFile, "--blobs-list", path); code != 1 || !strings.Contains(out, "exists") {
			t.Errorf("list over %s: %d %s", path, code, out)
		}
	}
	if !maps.Equal(tree(t, src), was) || !maps.Equal(tree(t, dir), wasData) {
		t.Fatal("a list replaced a file")
	}

	junk := filepath.Join(t.TempDir(), "junk.db")
	if err := os.WriteFile(junk, []byte("not a database, however long this line may be"), 0o600); err != nil {
		t.Fatal(err)
	}
	newer := filepath.Join(t.TempDir(), "newer.db")
	copyFile(t, backupFile, newer)
	n := openStore(t, newer)
	exec(t, n, `INSERT INTO schema_migrations (name) VALUES ('999_future.sql')`)
	n.Close()
	half := filepath.Join(t.TempDir(), "half.db")
	copyFile(t, backupFile, half)
	copyFile(t, backupFile, half+"-wal")
	for _, path := range []string{junk, newer, half, filepath.Join(src, "absent.db")} {
		none := filepath.Join(t.TempDir(), "list")
		if code, out := cli("restore", "--check-only", path, "--blobs-list", none); code != 1 || out == "" {
			t.Errorf("%s: %d %s", filepath.Base(path), code, out)
		}
		if _, err := os.Stat(none); !os.IsNotExist(err) {
			t.Errorf("%s: a list was written", filepath.Base(path))
		}
	}
	for _, args := range [][]string{
		{"restore", "--check-only"},
		{"restore", "--check-only", backupFile, "--blobs-list"},
		{"restore", "--check-only", backupFile, "--other", "x"},
		{"restore", backupFile, "--blobs-list", "x"},
		{"restore", "--blobs-list"},
	} {
		if code, out := cli(args...); code != 2 || !strings.Contains(out, "usage") {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}
