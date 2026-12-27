package store

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var setupLine = regexp.MustCompile(`Setup code: ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})`)

func openLogged(t *testing.T, dir string) (*Store, string) {
	t.Helper()
	s, err := Open(filepath.Join(dir, "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := s.EnsureSetupCode(slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
		t.Fatal(err)
	}
	return s, buf.String()
}

func TestSetupCodePrintedOnce(t *testing.T) {
	dir := t.TempDir()
	s, out := openLogged(t, dir)
	m := setupLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no setup code line in %q", out)
	}
	hash, err := s.Setting("setup_code_hash")
	if err != nil || hash == "" {
		t.Fatalf("setup code hash not stored: %q %v", hash, err)
	}
	if bytes.Contains([]byte(hash), []byte(m[1])) {
		t.Fatal("setup code stored in plain text")
	}
	if !s.CheckSetupCode(m[1]) || s.CheckSetupCode("AAAA-AAAA-AAAA") {
		t.Fatal("setup code check wrong")
	}
	s.Close()

	s2, out2 := openLogged(t, dir)
	defer s2.Close()
	if setupLine.MatchString(out2) {
		t.Fatalf("second start printed a code: %q", out2)
	}
	if !s2.CheckSetupCode(m[1]) {
		t.Fatal("code should still work until the first sign-up")
	}
}

func TestServerSecretIsStable(t *testing.T) {
	dir := t.TempDir()
	s, _ := openLogged(t, dir)
	a := s.ServerSecret()
	s.Close()
	s2, _ := openLogged(t, dir)
	defer s2.Close()
	if len(a) != 32 || !bytes.Equal(a, s2.ServerSecret()) {
		t.Fatal("server secret not stable")
	}
}

func TestGenerationIsMadeOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	s, _ := openLogged(t, dir)
	g, err := s.Setting(KeyGeneration)
	if err != nil || len(g) < 16 {
		t.Fatalf("a fresh database has no generation: %q %v", g, err)
	}
	s.Close()
	s2, _ := openLogged(t, dir)
	defer s2.Close()
	if again, _ := s2.Setting(KeyGeneration); again != g {
		t.Fatalf("the generation changed on restart: %q then %q", g, again)
	}
}

// asBefore008 turns the database back into one made before restores were
// kept as a history, with restored heads when heads is not empty.
func asBefore008(t *testing.T, s *Store, heads map[string]int64) {
	t.Helper()
	for _, q := range []string{
		`DROP TABLE restores`,
		`DROP TABLE restore_heads`,
		`DROP INDEX changes_time`,
		`CREATE TABLE restored_heads (vault_id TEXT PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE, head_seq INTEGER NOT NULL)`,
		`DELETE FROM schema_migrations WHERE name = '008_restore_history.sql'`,
		`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('u', 'u@example.com', '', '', '', '', '', '', '', '', 1)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for v, h := range heads {
		if _, err := s.DB.Exec(`INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES (?, 'u', '', ?, 1)`, v, h+5); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(`INSERT INTO restored_heads (vault_id, head_seq) VALUES (?, ?)`, v, h); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrationKeepsAnEarlierRestore(t *testing.T) {
	// Restored before the history was kept: that restore becomes its
	// first entry, under the current generation.
	dir := t.TempDir()
	s, _ := openLogged(t, dir)
	asBefore008(t, s, map[string]int64{"va": 7, "vb": 0})
	gen, _ := s.Setting(KeyGeneration)
	s.Close()
	s, _ = openLogged(t, dir)
	defer s.Close()
	var n, seq, at int64
	var g string
	if err := s.DB.QueryRow(`SELECT COUNT(*), MAX(seq), MAX(generation), MAX(at) FROM restores`).Scan(&n, &seq, &g, &at); err != nil {
		t.Fatal(err)
	}
	if n != 1 || g != gen || at <= 0 {
		t.Fatalf("restores: %d %q %d (generation %q)", n, g, at, gen)
	}
	rows, err := s.DB.Query(`SELECT vault_id, head_seq FROM restore_heads WHERE restore_seq = ? ORDER BY vault_id`, seq)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var v string
		var h int64
		if err := rows.Scan(&v, &h); err != nil {
			t.Fatal(err)
		}
		got = append(got, v+"="+strconv.FormatInt(h, 10))
	}
	rows.Close()
	if strings.Join(got, " ") != "va=7 vb=0" {
		t.Fatalf("restore heads: %v", got)
	}
	if _, err := s.DB.Exec(`SELECT 1 FROM restored_heads`); err == nil {
		t.Fatal("the old table is still there")
	}

	// Never restored: the history stays empty.
	dir = t.TempDir()
	s2, _ := openLogged(t, dir)
	asBefore008(t, s2, nil)
	s2.Close()
	s2, _ = openLogged(t, dir)
	defer s2.Close()
	if err := s2.DB.QueryRow(`SELECT COUNT(*) FROM restores`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("restores without a restore: %d %v", n, err)
	}
}
