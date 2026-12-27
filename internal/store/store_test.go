package store

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"regexp"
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
