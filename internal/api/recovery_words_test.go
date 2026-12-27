package api

import (
	"testing"

	"github.com/tessera-notes/tessera-server/internal/secret"
)

// confirmed is what /me says about the account's recovery words.
func (s *testServer) confirmed(token string) bool {
	s.t.Helper()
	r := s.do("GET", "/me", token, nil)
	v, ok := r.body["recoveryConfirmed"].(bool)
	if r.status != 200 || !ok {
		s.t.Fatalf("me: %d %s", r.status, r.raw)
	}
	return v
}

func (s *testServer) confirmRecovery(token, recoveryAuth string) resp {
	return s.do("POST", "/auth/recovery/confirm", token, map[string]any{"recoveryAuth": recoveryAuth})
}

func (s *testServer) replaceRecovery(token string, body map[string]any) resp {
	return s.do("POST", "/auth/recovery/replace", token, body)
}

// replaceBody is new recovery words for an account with no next key and no
// previous keys.
func replaceBody(authKey string) map[string]any {
	return map[string]any{"authKey": authKey, "encPrivateRecovery": b64(137), "recoveryAuth": b64(32)}
}

const recoveryColumns = "enc_private_recovery, recovery_auth_hash, enc_next_key_recovery, enc_previous_keys_recovery"

func (s *testServer) recoveryCopies(id string) (c [4]string) {
	s.t.Helper()
	s.userColumns(id, recoveryColumns, &c[0], &c[1], &c[2], &c[3])
	return c
}

func TestRecoveryConfirm(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")
	b := s.signupRecoverable("b@example.com")
	if s.confirmed(a.token) {
		t.Fatal("confirmed at sign-up")
	}
	if r := s.confirmRecovery("", a.recoveryAuth); r.status != 401 {
		t.Fatalf("confirm without a session: %d %s", r.status, r.raw)
	}
	for _, bad := range []string{"", b64(31), "not base64!"} {
		if r := s.confirmRecovery(a.token, bad); r.status != 400 {
			t.Fatalf("confirm %q: %d %s", bad, r.status, r.raw)
		}
	}
	// Words of another account, or any others, are not this account's.
	for _, other := range []string{b.recoveryAuth, b64(32)} {
		if r := s.confirmRecovery(a.token, other); r.status != 409 || r.body["error"] != "recovery_changed" {
			t.Fatalf("confirm other words: %d %s", r.status, r.raw)
		}
	}
	if s.confirmed(a.token) {
		t.Fatal("a refused confirmation was recorded")
	}
	for range 2 {
		if r := s.confirmRecovery(a.token, a.recoveryAuth); r.status != 204 {
			t.Fatalf("confirm: %d %s", r.status, r.raw)
		}
	}
	if !s.confirmed(a.token) || s.confirmed(b.token) {
		t.Fatal("confirm must mark the caller's account only")
	}

	// A key replacement makes new words, which nobody has saved yet.
	newKey := b64(32)
	if r := s.do("POST", "/auth/keys", a.token, keysBody(a.account, newKey)); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	a.authKey = newKey
	if s.confirmed(a.token) {
		t.Fatal("still confirmed after a key replacement")
	}
	// Unless the client says they were saved.
	body := keysBody(a.account, b64(32))
	body["recoveryConfirmed"] = true
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	if !s.confirmed(a.token) {
		t.Fatal("key replacement with recoveryConfirmed")
	}

	signed := s.signupRecoverable("c@example.com", func(b map[string]any) { b["recoveryConfirmed"] = true })
	if !s.confirmed(signed.token) {
		t.Fatal("sign-up with recoveryConfirmed")
	}
}

func TestRecoveryReplaceNeedsPassword(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")
	if r := s.confirmRecovery(a.token, a.recoveryAuth); r.status != 204 {
		t.Fatalf("confirm: %d %s", r.status, r.raw)
	}
	token := s.startToken(a)
	before := s.recoveryCopies(a.userID)

	if r := s.replaceRecovery("", replaceBody(a.authKey)); r.status != 401 {
		t.Fatalf("without a session: %d %s", r.status, r.raw)
	}
	for _, field := range []string{"encPrivateRecovery", "recoveryAuth"} {
		body := replaceBody(a.authKey)
		delete(body, field)
		if r := s.replaceRecovery(a.token, body); r.status != 400 {
			t.Fatalf("without %s: %d %s", field, r.status, r.raw)
		}
	}
	for field, v := range map[string]string{"recoveryAuth": b64(31), "encNextKeyRecovery": "not base64!", "encPreviousKeysRecovery": b64(5000)} {
		body := replaceBody(a.authKey)
		body[field] = v
		if r := s.replaceRecovery(a.token, body); r.status != 400 {
			t.Fatalf("bad %s: %d %s", field, r.status, r.raw)
		}
	}
	for i, key := range []string{b64(32), "", "not base64!"} {
		if r := s.replaceRecovery(a.token, replaceBody(key)); r.status != 401 || r.body["error"] != "bad_credentials" {
			t.Fatalf("wrong authKey %d: %d %s", i, r.status, r.raw)
		}
	}
	if s.recoveryCopies(a.userID) != before || !s.confirmed(a.token) {
		t.Fatal("a refused replacement changed the account")
	}
	if r := s.recoverFinish(finishBody(token, a.authKey, nil)); r.status != 204 {
		t.Fatalf("a refused replacement voided the reset token: %d %s", r.status, r.raw)
	}

	// The guesses count like password checks.
	a.token = s.login(a.account, "again").body["token"].(string)
	for i := 3; i < 10; i++ {
		if r := s.replaceRecovery(a.token, replaceBody(b64(32))); r.status != 401 {
			t.Fatalf("attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	if r := s.replaceRecovery(a.token, replaceBody(a.authKey)); r.status != 429 || r.body["error"] != "rate_limited" {
		t.Fatalf("limit: %d %s", r.status, r.raw)
	}
	if r := s.login(a.account, "x"); r.status != 429 {
		t.Fatalf("login shares the limit: %d %s", r.status, r.raw)
	}
}

func TestRecoveryReplaceVoidsOldWords(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")
	other := s.login(a.account, "Phone").body["token"].(string)
	const kept = "enc_private_master, box_public, sign_public, auth_hash, enc_next_key, next_sign_hash, enc_previous_keys"
	stored := func() (c [7]string) {
		s.userColumns(a.userID, kept, &c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6])
		return c
	}
	before := stored()
	if r := s.confirmRecovery(a.token, a.recoveryAuth); r.status != 204 {
		t.Fatalf("confirm: %d %s", r.status, r.raw)
	}
	token := s.startToken(a)

	// Copies of keys the account does not have are refused.
	for _, field := range []string{"encNextKeyRecovery", "encPreviousKeysRecovery"} {
		body := replaceBody(a.authKey)
		body[field] = b64(100)
		if r := s.replaceRecovery(a.token, body); r.status != 400 {
			t.Fatalf("unexpected %s: %d %s", field, r.status, r.raw)
		}
	}

	body := replaceBody(a.authKey)
	if r := s.replaceRecovery(a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	if s.confirmed(a.token) {
		t.Fatal("new words are still marked as saved")
	}
	if stored() != before {
		t.Fatal("something besides the recovery copies changed")
	}
	if r := s.do("GET", "/me", other, nil); r.status != 200 {
		t.Fatalf("another device was signed out: %d", r.status)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 401 || r.body["error"] != "bad_reset_token" {
		t.Fatalf("token from the old words: %d %s", r.status, r.raw)
	}
	if r := s.recoverStart(a.email, a.recoveryAuth); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("old words: %d %s", r.status, r.raw)
	}
	r := s.recoverStart(a.email, body["recoveryAuth"].(string))
	if r.status != 200 || r.body["encPrivateRecovery"] != body["encPrivateRecovery"] {
		t.Fatalf("new words: %d %s", r.status, r.raw)
	}
	// A device still showing the old words cannot mark the new ones saved.
	if r := s.confirmRecovery(other, a.recoveryAuth); r.status != 409 || r.body["error"] != "recovery_changed" || s.confirmed(other) {
		t.Fatalf("confirm replaced words: %d %s", r.status, r.raw)
	}
	if r := s.confirmRecovery(a.token, body["recoveryAuth"].(string)); r.status != 204 || !s.confirmed(a.token) {
		t.Fatalf("confirm new words: %d %s", r.status, r.raw)
	}
}

func TestRecoveryReplaceCoversEveryKey(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")
	// A next key from the bootstrap has no recovery copy; new words add one.
	if r := s.do("POST", "/auth/next-key", a.token, map[string]any{"authKey": a.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)}); r.status != 204 {
		t.Fatalf("bootstrap: %d %s", r.status, r.raw)
	}
	if r := s.replaceRecovery(a.token, replaceBody(a.authKey)); r.status != 400 {
		t.Fatalf("without the next-key copy: %d %s", r.status, r.raw)
	}
	body := replaceBody(a.authKey)
	body["encNextKeyRecovery"] = b64(101)
	if r := s.replaceRecovery(a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	if c := s.recoveryCopies(a.userID); c[2] != body["encNextKeyRecovery"] || c[3] != "" {
		t.Fatalf("copies: %v", c)
	}

	// After a key replacement the account has previous keys too.
	newKey := b64(32)
	if r := s.do("POST", "/auth/keys", a.token, keysBody(a.account, newKey)); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	body = replaceBody(newKey)
	body["encNextKeyRecovery"], body["encPreviousKeysRecovery"] = b64(101), b64(201)
	for _, field := range []string{"encNextKeyRecovery", "encPreviousKeysRecovery"} {
		v := body[field]
		delete(body, field)
		if r := s.replaceRecovery(a.token, body); r.status != 400 {
			t.Fatalf("without %s: %d %s", field, r.status, r.raw)
		}
		body[field] = v
	}
	if r := s.replaceRecovery(a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	r := s.recoverStart(a.email, body["recoveryAuth"].(string))
	if r.status != 200 || r.body["encPrivateRecovery"] != body["encPrivateRecovery"] ||
		r.body["encNextKeyRecovery"] != body["encNextKeyRecovery"] || r.body["encPreviousKeysRecovery"] != body["encPreviousKeysRecovery"] {
		t.Fatalf("start: %d %s", r.status, r.raw)
	}
}

func TestRecoveryConfirmRateLimited(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")
	// The right words never count.
	for i := range 12 {
		if r := s.confirmRecovery(a.token, a.recoveryAuth); r.status != 204 {
			t.Fatalf("match %d: %d %s", i, r.status, r.raw)
		}
	}
	for i := range 10 {
		if r := s.confirmRecovery(a.token, b64(32)); r.status != 409 {
			t.Fatalf("mismatch %d: %d %s", i, r.status, r.raw)
		}
	}
	runs := secret.Runs()
	for _, words := range []string{b64(32), a.recoveryAuth} {
		if r := s.confirmRecovery(a.token, words); r.status != 429 || r.body["error"] != "rate_limited" {
			t.Fatalf("limit: %d %s", r.status, r.raw)
		}
	}
	if n := secret.Runs() - runs; n != 0 {
		t.Fatalf("a limited confirmation ran Argon2id %d times", n)
	}
	// The budget is the login one.
	if r := s.login(a.account, "x"); r.status != 429 {
		t.Fatalf("login: %d %s", r.status, r.raw)
	}
}
