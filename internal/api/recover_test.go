package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/tessera-notes/tessera-server/internal/secret"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// recoverAccount is an account whose recovery proof and stored blobs the
// test knows.
type recoverAccount struct {
	account
	recoveryAuth string
	signup       map[string]any
}

// signupRecoverable signs up with a known recoveryAuth; mutate edits the body.
func (s *testServer) signupRecoverable(email string, mutate ...func(map[string]any)) recoverAccount {
	s.t.Helper()
	key, rec := b64(32), b64(32)
	n, _ := s.store.UserCount()
	code := ""
	if n == 0 {
		code = s.setupCode
	}
	body := signupBody(email, key, code)
	body["recoveryAuth"] = rec
	for _, m := range mutate {
		m(body)
	}
	r := s.do("POST", "/auth/signup", "", body)
	if r.status != 200 {
		s.t.Fatalf("signup %s: %d %s", email, r.status, r.raw)
	}
	return recoverAccount{
		account:      account{email: email, authKey: key, token: r.body["token"].(string), userID: r.body["userId"].(string), deviceID: r.body["deviceId"].(string)},
		recoveryAuth: rec,
		signup:       body,
	}
}

func (s *testServer) recoverStart(email, recoveryAuth string) resp {
	return s.do("POST", "/auth/recover/start", "", map[string]any{"email": email, "recoveryAuth": recoveryAuth})
}

// recoverFrom is recoverStart from a client address a trusted proxy names.
func (s *testServer) recoverFrom(ip, email, recoveryAuth string) resp {
	s.t.Helper()
	j, _ := json.Marshal(map[string]any{"email": email, "recoveryAuth": recoveryAuth})
	req, _ := http.NewRequest("POST", s.URL+"/api/v1/auth/recover/start", bytes.NewReader(j))
	req.Header.Set("X-Forwarded-For", ip)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, raw: raw}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

// finishBody is a reset for an account with no previous keys; extra adds or
// overrides fields.
func finishBody(token, newAuthKey string, extra map[string]any) map[string]any {
	b := map[string]any{"resetToken": token, "newKdfSalt": b64(16), "newAuthKey": newAuthKey, "encPrivateMaster": b64(136)}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func (s *testServer) recoverFinish(body map[string]any) resp {
	return s.do("POST", "/auth/recover/finish", "", body)
}

// startToken starts a reset that must succeed and returns its token.
func (s *testServer) startToken(a recoverAccount) string {
	s.t.Helper()
	r := s.recoverStart(a.email, a.recoveryAuth)
	if r.status != 200 {
		s.t.Fatalf("recover start: %d %s", r.status, r.raw)
	}
	return r.body["resetToken"].(string)
}

func TestRecoverRoundTrip(t *testing.T) {
	s := newTestServer(t)
	s.signup("admin@example.com")
	a := s.signupRecoverable("a@example.com", func(b map[string]any) { withNextKey(b) })
	v := b64(16)
	vb := vaultBody(v, a.userID)
	vb["membership"].(map[string]any)["record"].(map[string]any)["nextSignHash"] = a.signup["nextSignHash"]
	if r := s.do("POST", "/vaults", a.token, vb); r.status != 200 {
		t.Fatalf("create vault: %d %s", r.status, r.raw)
	}
	phone := s.login(a.account, "Phone")
	if phone.status != 200 {
		t.Fatalf("second device: %d %s", phone.status, phone.raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, ws, map[string]any{"auth": phone.body["token"]}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, ws, a.account, v)

	start := s.recoverStart("  A@Example.com ", a.recoveryAuth)
	if start.status != 200 {
		t.Fatalf("start: %d %s", start.status, start.raw)
	}
	kdf, _ := start.body["kdf"].(map[string]any)
	if start.body["encPrivateRecovery"] != a.signup["encPrivateRecovery"] || start.body["encNextKeyRecovery"] != a.signup["encNextKeyRecovery"] ||
		start.body["encPreviousKeysRecovery"] != "" || kdf["alg"] != "argon2id13" || kdf["memKiB"].(float64) != 65536 {
		t.Fatalf("start answer: %s", start.raw)
	}
	token, _ := start.body["resetToken"].(string)
	if len(token) < 40 {
		t.Fatalf("reset token: %q", token)
	}

	// A malformed request does not spend the token.
	if r := s.recoverFinish(finishBody(token, "short", map[string]any{"encNextKey": b64(100)})); r.status != 400 {
		t.Fatalf("bad newAuthKey: %d %s", r.status, r.raw)
	}
	// The account has a next key, so its rewrap is required.
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 400 {
		t.Fatalf("missing encNextKey: %d %s", r.status, r.raw)
	}
	// It has no previous keys, so none are taken.
	if r := s.recoverFinish(finishBody(token, b64(32), map[string]any{"encNextKey": b64(100), "encPreviousKeys": b64(200)})); r.status != 400 {
		t.Fatalf("unexpected encPreviousKeys: %d %s", r.status, r.raw)
	}

	newKey, newSalt, newMaster, newNext := b64(32), b64(16), b64(136), b64(100)
	r := s.recoverFinish(map[string]any{"resetToken": token, "newKdfSalt": newSalt, "newAuthKey": newKey, "encPrivateMaster": newMaster, "encNextKey": newNext})
	if r.status != 204 {
		t.Fatalf("finish: %d %s", r.status, r.raw)
	}

	// Every session ends, open sockets at once.
	for _, tok := range []string{a.token, phone.body["token"].(string)} {
		if me := s.do("GET", "/me", tok, nil); me.status != 401 || me.body["error"] != "session_revoked" {
			t.Fatalf("old session: %d %s", me.status, me.raw)
		}
	}
	began := time.Now()
	var err error
	for err == nil {
		_, _, err = ws.Read(ctx)
	}
	if websocket.CloseStatus(err) != 4001 || time.Since(began) > 3*time.Second {
		t.Fatalf("socket after reset: %v after %v", err, time.Since(began))
	}
	var n int
	if err := s.store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM sessions WHERE user_id = ?) + (SELECT COUNT(*) FROM devices WHERE user_id = ?)`, a.userID, a.userID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions and devices left: %d %v", n, err)
	}

	if r := s.login(a.account, "old"); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("old password: %d %s", r.status, r.raw)
	}
	a.authKey = newKey
	l := s.login(a.account, "new")
	if l.status != 200 || l.body["encPrivateMaster"] != newMaster {
		t.Fatalf("new password: %d %s", l.status, l.raw)
	}
	if p := s.do("POST", "/auth/prelogin", "", map[string]any{"email": a.email}); p.body["kdfSalt"] != newSalt {
		t.Fatalf("prelogin salt: %s", p.raw)
	}
	var nextKey, nextRecovery, nextHash, privRecovery string
	s.userColumns(a.userID, "enc_next_key, enc_next_key_recovery, next_sign_hash, enc_private_recovery", &nextKey, &nextRecovery, &nextHash, &privRecovery)
	if nextKey != newNext || nextRecovery != a.signup["encNextKeyRecovery"] || nextHash != a.signup["nextSignHash"] || privRecovery != a.signup["encPrivateRecovery"] {
		t.Fatalf("stored keys: %q %q %q %q", nextKey, nextRecovery, nextHash, privRecovery)
	}
	// The recovery copies are unchanged, so the same words work again.
	if r := s.recoverStart(a.email, a.recoveryAuth); r.status != 200 || r.body["encPrivateRecovery"] != a.signup["encPrivateRecovery"] {
		t.Fatalf("start again: %d %s", r.status, r.raw)
	}
}

func TestRecoverRewrapsPreviousKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com", func(b map[string]any) { withNextKey(b) })
	// A key replacement gives the account previous keys and new words.
	newKey := b64(32)
	keys := keysBody(a.account, newKey)
	if r := s.do("POST", "/auth/keys", a.token, keys); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	a.authKey, a.recoveryAuth = newKey, keys["recoveryAuth"].(string)
	start := s.recoverStart(a.email, a.recoveryAuth)
	if start.status != 200 || start.body["encPreviousKeysRecovery"] != keys["encPreviousKeysRecovery"] ||
		start.body["encNextKeyRecovery"] != keys["encNextKeyRecovery"] || start.body["encPrivateRecovery"] != keys["encPrivateRecovery"] {
		t.Fatalf("start: %d %s", start.status, start.raw)
	}
	token := start.body["resetToken"].(string)
	if r := s.recoverFinish(finishBody(token, b64(32), map[string]any{"encNextKey": b64(100)})); r.status != 400 {
		t.Fatalf("missing encPreviousKeys: %d %s", r.status, r.raw)
	}
	prev := b64(200)
	if r := s.recoverFinish(finishBody(token, b64(32), map[string]any{"encNextKey": b64(100), "encPreviousKeys": prev})); r.status != 204 {
		t.Fatalf("finish: %d %s", r.status, r.raw)
	}
	var stored, storedRecovery string
	s.userColumns(a.userID, "enc_previous_keys, enc_previous_keys_recovery", &stored, &storedRecovery)
	if stored != prev || storedRecovery != keys["encPreviousKeysRecovery"] {
		t.Fatalf("previous keys: %q %q", stored, storedRecovery)
	}
}

// The start answer names the account's public keys, so that the client can
// tell whether the keys the words open are the account's current ones
// before it resets the password with them.
func TestRecoverStartNamesTheCurrentPublicKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com", func(b map[string]any) { withNextKey(b) })
	start := s.recoverStart(a.email, a.recoveryAuth)
	if start.status != 200 || start.body["signPublic"] != a.signup["signPublic"] || start.body["boxPublic"] != a.signup["boxPublic"] {
		t.Fatalf("start: %d %s", start.status, start.raw)
	}
	keys := keysBody(a.account, b64(32))
	if r := s.do("POST", "/auth/keys", a.token, keys); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	start = s.recoverStart(a.email, keys["recoveryAuth"].(string))
	if start.status != 200 || start.body["signPublic"] != keys["signPublic"] || start.body["boxPublic"] != keys["boxPublic"] {
		t.Fatalf("start after a key replacement: %d %s", start.status, start.raw)
	}
}

func TestRecoverNoOracleAndLimits(t *testing.T) {
	s := newTestServer(t, trustLoopback)
	s.signup("admin@example.com")
	a := s.signupRecoverable("a@example.com", func(b map[string]any) { withNextKey(b) })

	// Wrong words for a real email and any words for an unknown one answer
	// alike, after the same work.
	timed := func(ip, email, rec string) (resp, time.Duration) {
		began := time.Now()
		r := s.recoverFrom(ip, email, rec)
		return r, time.Since(began)
	}
	var wrong, unknown time.Duration
	for i := 0; i < 3; i++ {
		r1, d := timed("2.2.2.1", a.email, b64(32))
		wrong += d
		r2, d := timed("2.2.2.2", "nobody@example.com", b64(32))
		unknown += d
		if r1.status != 401 || r1.body["error"] != "bad_credentials" || r2.status != 401 || !bytes.Equal(r1.raw, r2.raw) {
			t.Fatalf("answers differ: %d %s / %d %s", r1.status, r1.raw, r2.status, r2.raw)
		}
	}
	if diff := (wrong - unknown) / 3; diff > 50*time.Millisecond || diff < -50*time.Millisecond {
		t.Fatalf("timing differs by %v", diff)
	}
	// A malformed proof is just wrong.
	if r := s.recoverFrom("2.2.2.3", a.email, "not base64!"); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("malformed proof: %d %s", r.status, r.raw)
	}

	// Per email: 10 failures from 10 addresses, then even the right words
	// from a fresh address are refused. The six above count too.
	for i := 4; i < 10; i++ {
		if r := s.recoverFrom("3.3.3."+strconv.Itoa(i), a.email, b64(32)); r.status != 401 {
			t.Fatalf("email attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	if r := s.recoverFrom("3.3.4.1", a.email, a.recoveryAuth); r.status != 429 || r.body["error"] != "rate_limited" {
		t.Fatalf("email limit: %d %s", r.status, r.raw)
	}
	// Recovery and login share the limit of an email.
	if r := s.do("POST", "/auth/login", "", map[string]any{"email": a.email, "authKey": a.authKey, "device": map[string]any{"name": "x", "platform": "linux"}}); r.status != 429 {
		t.Fatalf("login under the email limit: %d %s", r.status, r.raw)
	}

	// Per address: 10 failures for 10 unknown emails, then the right words
	// of a real account from that address are refused.
	b := s.signupRecoverable("b@example.com")
	for i := 0; i < 10; i++ {
		if r := s.recoverFrom("4.4.4.4", "ghost"+strconv.Itoa(i)+"@example.com", b64(32)); r.status != 401 {
			t.Fatalf("address attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	if r := s.recoverFrom("4.4.4.4", b.email, b.recoveryAuth); r.status != 429 || r.body["error"] != "rate_limited" {
		t.Fatalf("address limit: %d %s", r.status, r.raw)
	}
	if r := s.recoverFrom("4.4.4.5", b.email, b.recoveryAuth); r.status != 200 {
		t.Fatalf("other address: %d %s", r.status, r.raw)
	}

	// A disabled account says so only to the right words.
	if _, err := s.store.DB.Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, b.userID); err != nil {
		t.Fatal(err)
	}
	if r := s.recoverFrom("5.5.5.5", b.email, b64(32)); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong words, disabled: %d %s", r.status, r.raw)
	}
	if r := s.recoverFrom("5.5.5.5", b.email, b.recoveryAuth); r.status != 403 || r.body["error"] != "account_disabled" {
		t.Fatalf("right words, disabled: %d %s", r.status, r.raw)
	}
}

func TestRecoverTokenSingleUseAndExpiry(t *testing.T) {
	s := newTestServer(t)
	a := s.signupRecoverable("a@example.com")

	before := store.Now()
	token := s.startToken(a)
	var hash string
	var expires int64
	if err := s.store.DB.QueryRow(`SELECT token_hash, expires_at FROM reset_tokens WHERE user_id = ?`, a.userID).Scan(&hash, &expires); err != nil {
		t.Fatal(err)
	}
	if hash != secret.TokenHash(token) || expires < before+10*60_000 || expires > store.Now()+10*60_000 {
		t.Fatalf("stored token: %q %d", hash, expires-before)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 204 {
		t.Fatalf("finish: %d %s", r.status, r.raw)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 401 || r.body["error"] != "bad_reset_token" {
		t.Fatalf("reuse: %d %s", r.status, r.raw)
	}
	for _, bad := range []string{"", b64(32), "x"} {
		if r := s.recoverFinish(finishBody(bad, b64(32), nil)); r.status != 401 || r.body["error"] != "bad_reset_token" {
			t.Fatalf("token %q: %d %s", bad, r.status, r.raw)
		}
	}

	// Past ten minutes the token is refused.
	token = s.startToken(a)
	if _, err := s.store.DB.Exec(`UPDATE reset_tokens SET expires_at = ?`, store.Now()-1); err != nil {
		t.Fatal(err)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 401 || r.body["error"] != "bad_reset_token" {
		t.Fatalf("expired: %d %s", r.status, r.raw)
	}

	// A newer start replaces the older token.
	older := s.startToken(a)
	newer := s.startToken(a)
	if r := s.recoverFinish(finishBody(older, b64(32), nil)); r.status != 401 {
		t.Fatalf("older token: %d %s", r.status, r.raw)
	}

	// Two finishes racing with one token: exactly one wins.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = s.recoverFinish(finishBody(newer, b64(32), nil)).status
		}()
	}
	wg.Wait()
	if !(codes[0] == 204 && codes[1] == 401) && !(codes[0] == 401 && codes[1] == 204) {
		t.Fatalf("racing finishes: %v", codes)
	}

	// A key replacement gives new words: a token from the old ones is void.
	d := s.signupRecoverable("d@example.com", func(b map[string]any) { withNextKey(b) })
	token = s.startToken(d)
	if r := s.do("POST", "/auth/keys", d.token, keysBody(d.account, b64(32))); r.status != 204 {
		t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), map[string]any{"encNextKey": b64(100), "encPreviousKeys": b64(200)})); r.status != 401 || r.body["error"] != "bad_reset_token" {
		t.Fatalf("token across key replacement: %d %s", r.status, r.raw)
	}

	// A token is refused once the account is disabled.
	b := s.signupRecoverable("b@example.com")
	token = s.startToken(b)
	if _, err := s.store.DB.Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, b.userID); err != nil {
		t.Fatal(err)
	}
	if r := s.recoverFinish(finishBody(token, b64(32), nil)); r.status != 403 || r.body["error"] != "account_disabled" {
		t.Fatalf("finish while disabled: %d %s", r.status, r.raw)
	}
}

func TestRecoverSetsFreshNextKeyOnlyWhenMissing(t *testing.T) {
	s := newTestServer(t)
	fresh := func() map[string]any {
		return map[string]any{"nextSignHash": b64(32), "encNextKey": b64(100), "encNextKeyRecovery": b64(100)}
	}

	// An account with a recovery copy of its next key keeps its commitment:
	// a fresh next key is refused.
	a := s.signupRecoverable("a@example.com", func(b map[string]any) { withNextKey(b) })
	token := s.startToken(a)
	for _, extra := range []map[string]any{
		fresh(),
		{"encNextKey": b64(100), "nextSignHash": b64(32)},
		{"encNextKey": b64(100), "encNextKeyRecovery": b64(100)},
	} {
		if r := s.recoverFinish(finishBody(token, b64(32), extra)); r.status != 400 {
			t.Fatalf("fresh next key with a recovery copy %v: %d %s", extra, r.status, r.raw)
		}
	}
	next := b64(100)
	if r := s.recoverFinish(finishBody(token, b64(32), map[string]any{"encNextKey": next})); r.status != 204 {
		t.Fatalf("finish: %d %s", r.status, r.raw)
	}
	var key, rec, hash string
	s.userColumns(a.userID, "enc_next_key, enc_next_key_recovery, next_sign_hash", &key, &rec, &hash)
	if key != next || rec != a.signup["encNextKeyRecovery"] || hash != a.signup["nextSignHash"] {
		t.Fatalf("next key with a recovery copy: %q %q %q", key, rec, hash)
	}

	// An account that bootstrapped its next key has no recovery copy: the
	// reset must bring a fresh next key with one.
	b := s.signupRecoverable("b@example.com")
	if r := s.do("POST", "/auth/next-key", b.token, map[string]any{"authKey": b.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)}); r.status != 204 {
		t.Fatalf("bootstrap: %d %s", r.status, r.raw)
	}
	start := s.recoverStart(b.email, b.recoveryAuth)
	if start.status != 200 || start.body["encNextKeyRecovery"] != "" {
		t.Fatalf("start: %d %s", start.status, start.raw)
	}
	token = start.body["resetToken"].(string)
	for _, extra := range []map[string]any{
		nil,
		{"encNextKey": b64(100)},
		{"encNextKey": b64(100), "nextSignHash": b64(32)},
		{"encNextKey": b64(100), "nextSignHash": "short", "encNextKeyRecovery": b64(100)},
	} {
		if r := s.recoverFinish(finishBody(token, b64(32), extra)); r.status != 400 {
			t.Fatalf("incomplete fresh next key %v: %d %s", extra, r.status, r.raw)
		}
	}
	f := fresh()
	if r := s.recoverFinish(finishBody(token, b64(32), f)); r.status != 204 {
		t.Fatalf("finish with fresh next key: %d %s", r.status, r.raw)
	}
	s.userColumns(b.userID, "enc_next_key, enc_next_key_recovery, next_sign_hash", &key, &rec, &hash)
	if key != f["encNextKey"] || rec != f["encNextKeyRecovery"] || hash != f["nextSignHash"] {
		t.Fatalf("fresh next key: %q %q %q", key, rec, hash)
	}
	if r := s.recoverStart(b.email, b.recoveryAuth); r.status != 200 || r.body["encNextKeyRecovery"] != f["encNextKeyRecovery"] {
		t.Fatalf("start after: %d %s", r.status, r.raw)
	}

	// An account with no next key at all may stay without one, or gain one.
	c := s.signupRecoverable("c@example.com")
	if r := s.recoverFinish(finishBody(s.startToken(c), b64(32), nil)); r.status != 204 {
		t.Fatalf("no next key: %d %s", r.status, r.raw)
	}
	s.userColumns(c.userID, "enc_next_key, enc_next_key_recovery, next_sign_hash", &key, &rec, &hash)
	if key != "" || rec != "" || hash != "" {
		t.Fatalf("no next key stored: %q %q %q", key, rec, hash)
	}
	f = fresh()
	if r := s.recoverFinish(finishBody(s.startToken(c), b64(32), f)); r.status != 204 {
		t.Fatalf("gain a next key: %d %s", r.status, r.raw)
	}
	s.userColumns(c.userID, "enc_next_key, enc_next_key_recovery, next_sign_hash", &key, &rec, &hash)
	if key != f["encNextKey"] || rec != f["encNextKeyRecovery"] || hash != f["nextSignHash"] {
		t.Fatalf("gained next key: %q %q %q", key, rec, hash)
	}
}
