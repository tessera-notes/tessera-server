package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/secret"
	"github.com/tessera-notes/tessera-server/internal/store"
)

func TestLoginRefusedWhenPasswordChangesDuringVerification(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.DB.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	key := make([]byte, 32)
	exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('u', 'a@example.com', '', '{}', ?, '', '', '', '', '', 0)`, secret.Hash(key))
	s := New(st, func() string { return "open" })
	replaced := secret.Hash([]byte("another password"))
	s.afterVerify = func() { exec(`UPDATE users SET auth_hash = ?`, replaced) }

	_, err = s.Login(context.Background(), "192.0.2.1", "a@example.com", base64.RawURLEncoding.EncodeToString(key), Device{Name: "Phone", Platform: "android"})
	if !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("login with the replaced password: %v", err)
	}
	var devices, sessions int
	if err := st.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM devices), (SELECT COUNT(*) FROM sessions)`).Scan(&devices, &sessions); err != nil {
		t.Fatal(err)
	}
	if devices != 0 || sessions != 0 {
		t.Fatalf("left %d devices and %d sessions", devices, sessions)
	}
}

// New recovery words must not be stored when the password they were
// authorised with is replaced, by a reset or a key replacement, before the
// write.
func TestReplaceRecoveryRefusedWhenPasswordChangesDuringVerification(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.DB.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	key := make([]byte, 32)
	exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('u', 'a@example.com', '', '{}', ?, '', '', '', 'old copy', 'old hash', 0)`, secret.Hash(key))
	s := New(st, func() string { return "open" })
	replaced := secret.Hash([]byte("another password"))
	s.afterVerify = func() { exec(`UPDATE users SET auth_hash = ?`, replaced) }

	in := signupInput("a@example.com")
	err = s.ReplaceRecovery(context.Background(), Session{UserID: "u", IP: "192.0.2.1"}, RecoveryInput{
		AuthKey: base64.RawURLEncoding.EncodeToString(key), EncPrivateRecovery: in.EncPrivateRecovery, RecoveryAuth: in.RecoveryAuth,
	})
	if !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("replace with the replaced password: %v", err)
	}
	var enc, hash string
	if err := st.DB.QueryRow(`SELECT enc_private_recovery, recovery_auth_hash FROM users`).Scan(&enc, &hash); err != nil {
		t.Fatal(err)
	}
	if enc != "old copy" || hash != "old hash" {
		t.Fatalf("stored %q %q", enc, hash)
	}
}

// Words replaced while a confirmation of the old ones is being checked must
// not be marked as saved.
func TestConfirmRecoveryRefusedWhenWordsChangeDuringVerification(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.DB.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	words := make([]byte, 32)
	exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('u', 'a@example.com', '', '{}', '', '', '', '', '', ?, 0)`, secret.Hash(words))
	s := New(st, func() string { return "open" })
	replaced := secret.Hash([]byte("new words"))
	s.afterVerify = func() { exec(`UPDATE users SET recovery_auth_hash = ?`, replaced) }

	err = s.ConfirmRecovery(context.Background(), Session{UserID: "u"}, base64.RawURLEncoding.EncodeToString(words))
	if !errors.Is(err, ErrRecoveryChanged) {
		t.Fatalf("confirm replaced words: %v", err)
	}
	var confirmed bool
	if err := st.DB.QueryRow(`SELECT recovery_confirmed_at IS NOT NULL FROM users`).Scan(&confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed {
		t.Fatal("marked as saved")
	}
}

func signupInput(email string) SignupInput {
	b := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	return SignupInput{
		Email: email, KdfSalt: b(16), Kdf: DefaultKDF, AuthKey: b(32), BoxPublic: b(32), SignPublic: b(32),
		EncPrivateMaster: b(64), EncPrivateRecovery: b(64), RecoveryAuth: b(32),
		Device: Device{Name: "Laptop", Platform: "linux"},
	}
}

func TestInviteModeSignupWithoutAValidCodeDoesNoArgon2id(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB.Exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('admin', 'admin@example.com', '', '{}', '', '', '', '', '', '', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`INSERT INTO signup_codes (id, code_hash, created, expires_at) VALUES ('c', ?, 0, 9999999999999)`, secret.SignupCodeHash("GOOD-CODE")); err != nil {
		t.Fatal(err)
	}
	s := New(st, func() string { return "invite" })
	for i, in := range []SignupInput{signupInput("a@example.com"), signupInput("b@example.com"), signupInput("c@example.com")} {
		switch i {
		case 1:
			in.SignupCode = "WRONG-CODE"
		case 2:
			in.InviteID = "AAAAAAAAAAAAAAAAAAAAAA"
		}
		before := secret.Runs()
		_, _, err := s.Signup(context.Background(), "192.0.2.1", in)
		if !errors.Is(err, ErrBadSignupCode) {
			t.Fatalf("%d: %v", i, err)
		}
		if n := secret.Runs() - before; n != 0 {
			t.Fatalf("%d: a refused sign-up ran Argon2id %d times", i, n)
		}
	}
	in := signupInput("d@example.com")
	in.SignupCode = "good-code"
	if _, _, err := s.Signup(context.Background(), "192.0.2.1", in); err != nil {
		t.Fatalf("with the code: %v", err)
	}
	// The code is spent: the pre-check refuses it too.
	in = signupInput("e@example.com")
	in.SignupCode = "GOOD-CODE"
	before := secret.Runs()
	if _, _, err := s.Signup(context.Background(), "192.0.2.1", in); !errors.Is(err, ErrBadSignupCode) || secret.Runs() != before {
		t.Fatalf("a spent code: %v, %d runs", err, secret.Runs()-before)
	}
}

func TestLimiterForgetsIdleKeys(t *testing.T) {
	l := newLimiter(10, 20*time.Millisecond)
	for i := 0; i < 100; i++ {
		if _, ok := l.reserve(fmt.Sprint("ip:192.0.2.", i)); !ok {
			t.Fatal("refused")
		}
	}
	time.Sleep(30 * time.Millisecond)
	l.reserve("ip:198.51.100.1")
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d keys kept after their window passed", n)
	}
}
