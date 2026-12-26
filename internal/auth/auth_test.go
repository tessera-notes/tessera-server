package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"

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
