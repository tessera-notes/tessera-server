package api

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/secret"
)

func TestFirstSignupNeedsSetupCode(t *testing.T) {
	s := newTestServer(t)
	r := s.do("POST", "/auth/signup", "", signupBody("admin@example.com", b64(32), ""))
	if r.status != 403 || r.body["error"] != "setup_code_required" {
		t.Fatalf("no code: %d %s", r.status, r.raw)
	}
	r = s.do("POST", "/auth/signup", "", signupBody("admin@example.com", b64(32), "AAAA-BBBB-CCCC"))
	if r.status != 403 || r.body["error"] != "setup_code_required" {
		t.Fatalf("wrong code: %d %s", r.status, r.raw)
	}
	r = s.do("POST", "/auth/signup", "", signupBody("admin@example.com", b64(32), s.setupCode))
	if r.status != 200 || r.body["isAdmin"] != true {
		t.Fatalf("right code: %d %s", r.status, r.raw)
	}
	if h, _ := s.store.Setting("setup_code_hash"); h != "" {
		t.Fatal("setup code not spent")
	}
	r = s.do("POST", "/auth/signup", "", signupBody("second@example.com", b64(32), s.setupCode))
	if r.status != 200 || r.body["isAdmin"] != false {
		t.Fatalf("second user: %d %s", r.status, r.raw)
	}
}

func TestSignupModes(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.SignupMode = "invite" })
	s.signup("admin@example.com")
	r := s.do("POST", "/auth/signup", "", signupBody("other@example.com", b64(32), ""))
	if r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("invite mode: %d %s", r.status, r.raw)
	}
	c := newTestServer(t, func(c *config.Config) { c.SignupMode = "closed" })
	c.signup("admin@example.com")
	r = c.do("POST", "/auth/signup", "", signupBody("other@example.com", b64(32), ""))
	if r.status != 403 || r.body["error"] != "signup_closed" {
		t.Fatalf("closed mode: %d %s", r.status, r.raw)
	}
	o := newTestServer(t)
	o.signup("admin@example.com")
	o.signup("other@example.com")
	r = o.do("POST", "/auth/signup", "", signupBody("OTHER@example.com", b64(32), ""))
	if r.status != 409 || r.body["error"] != "email_taken" {
		t.Fatalf("duplicate email: %d %s", r.status, r.raw)
	}
}

func TestLoginReturnsEncryptedKey(t *testing.T) {
	s := newTestServer(t)
	body := signupBody("a@example.com", b64(32), s.setupCode)
	if r := s.do("POST", "/auth/signup", "", body); r.status != 200 {
		t.Fatal(r.status)
	}
	r := s.do("POST", "/auth/login", "", map[string]any{"email": "A@Example.com", "authKey": body["authKey"], "device": map[string]any{"name": "Phone", "platform": "android"}})
	if r.status != 200 {
		t.Fatalf("login: %d %s", r.status, r.raw)
	}
	for _, k := range []string{"encPrivateMaster", "boxPublic", "signPublic"} {
		if r.body[k] != body[k] {
			t.Fatalf("%s mismatch", k)
		}
	}
	if r.body["token"] == "" || r.body["deviceId"] == "" {
		t.Fatal("no session")
	}
	p := s.do("POST", "/auth/prelogin", "", map[string]any{"email": "a@example.com"})
	if p.body["kdfSalt"] != body["kdfSalt"] {
		t.Fatalf("prelogin salt: %s", p.raw)
	}
	me := s.do("GET", "/me", r.body["token"].(string), nil)
	if me.status != 200 || me.body["email"] != "a@example.com" || me.body["isAdmin"] != true {
		t.Fatalf("me: %d %s", me.status, me.raw)
	}
}

func TestLoginWrongKey(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	timeLogin := func(email, key string) (resp, time.Duration) {
		start := time.Now()
		r := s.do("POST", "/auth/login", "", map[string]any{"email": email, "authKey": key, "device": map[string]any{"name": "x", "platform": "linux"}})
		return r, time.Since(start)
	}
	var wrong, unknown time.Duration
	for i := 0; i < 3; i++ {
		r, d := timeLogin(a.email, b64(32))
		if r.status != 401 || r.body["error"] != "bad_credentials" {
			t.Fatalf("wrong key: %d %s", r.status, r.raw)
		}
		wrong += d
		r, d = timeLogin("nobody@example.com", b64(32))
		if r.status != 401 || r.body["error"] != "bad_credentials" {
			t.Fatalf("unknown email: %d %s", r.status, r.raw)
		}
		unknown += d
	}
	diff := (wrong - unknown) / 3
	if diff < 0 {
		diff = -diff
	}
	if diff > 50*time.Millisecond {
		t.Fatalf("timing differs by %v", diff)
	}
}

func TestPreloginUnknownEmailIsStable(t *testing.T) {
	s := newTestServer(t)
	a := s.do("POST", "/auth/prelogin", "", map[string]any{"email": "ghost@example.com"})
	b := s.do("POST", "/auth/prelogin", "", map[string]any{"email": "Ghost@Example.com"})
	c := s.do("POST", "/auth/prelogin", "", map[string]any{"email": "other@example.com"})
	if a.status != 200 || a.body["kdfSalt"] == nil || a.body["kdfSalt"] != b.body["kdfSalt"] || a.body["kdfSalt"] == c.body["kdfSalt"] {
		t.Fatalf("fake salts: %s %s %s", a.raw, b.raw, c.raw)
	}
	kdf := a.body["kdf"].(map[string]any)
	if kdf["alg"] != "argon2id13" || kdf["memKiB"].(float64) != 65536 || kdf["ops"].(float64) != 3 || kdf["par"].(float64) != 1 {
		t.Fatalf("kdf: %v", kdf)
	}
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	other := s.login(a, "Phone")
	otherToken := other.body["token"].(string)
	newKey := b64(32)
	r := s.do("POST", "/auth/password", a.token, map[string]any{"authKey": b64(32), "newKdfSalt": b64(16), "newAuthKey": newKey, "newEncPrivateMaster": b64(136)})
	if r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong current key: %d %s", r.status, r.raw)
	}
	r = s.do("POST", "/auth/password", a.token, map[string]any{"authKey": a.authKey, "newKdfSalt": b64(16), "newAuthKey": newKey, "newEncPrivateMaster": b64(136)})
	if r.status != 204 {
		t.Fatalf("change: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/me", otherToken, nil); r.status != 401 || r.body["error"] != "session_revoked" {
		t.Fatalf("other session: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/me", a.token, nil); r.status != 200 {
		t.Fatalf("own session: %d", r.status)
	}
	if r := s.login(a, "old"); r.status != 401 {
		t.Fatal("old key still works")
	}
	a.authKey = newKey
	if r := s.login(a, "new"); r.status != 200 {
		t.Fatal("new key fails")
	}
}

func TestDeleteDeviceEndsItsSession(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	phone := s.login(a, "Phone")
	list := s.do("GET", "/devices", a.token, nil)
	var devs []any
	if err := jsonUnmarshal(list.raw, &devs); err != nil || len(devs) != 2 {
		t.Fatalf("devices: %s", list.raw)
	}
	b := s.signup("b@example.com")
	if r := s.do("DELETE", "/devices/"+phone.body["deviceId"].(string), b.token, nil); r.status != 404 {
		t.Fatalf("other user deleted device: %d", r.status)
	}
	if r := s.do("DELETE", "/devices/"+phone.body["deviceId"].(string), a.token, nil); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/me", phone.body["token"].(string), nil); r.status != 401 || r.body["error"] != "session_revoked" {
		t.Fatalf("deleted device still signed in: %d", r.status)
	}
	if r := s.do("GET", "/me", "", nil); r.status != 401 || r.body["error"] != "unauthorized" {
		t.Fatalf("no token: %d %s", r.status, r.raw)
	}
	if r := s.do("POST", "/auth/logout", a.token, nil); r.status != 204 {
		t.Fatalf("logout: %d", r.status)
	}
	if r := s.do("GET", "/me", a.token, nil); r.status != 401 {
		t.Fatal("logout did not end session")
	}
}

func TestLoginRateLimit(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	bad := a
	bad.authKey = b64(32)
	for i := 0; i < 10; i++ {
		if r := s.login(bad, "x"); r.status != 401 {
			t.Fatalf("attempt %d: %d", i, r.status)
		}
	}
	if r := s.login(bad, "x"); r.status != 429 || r.body["error"] != "rate_limited" {
		t.Fatalf("11th attempt: %d %s", r.status, r.raw)
	}
	if r := s.login(a, "x"); r.status != 429 {
		t.Fatal("limit should hold for the email even with the right key")
	}
}

// withNextKey adds the three next-key fields to a sign-up body.
func withNextKey(b map[string]any) map[string]any {
	b["nextSignHash"], b["encNextKey"], b["encNextKeyRecovery"] = b64(32), b64(100), b64(100)
	return b
}

func (s *testServer) secrets(token, authKey string) resp {
	return s.do("POST", "/auth/secrets", token, map[string]any{"authKey": authKey})
}

// keysBody is a valid key replacement for the account.
func keysBody(a account, newAuthKey string) map[string]any {
	return map[string]any{
		"authKey": a.authKey, "newKdfSalt": b64(16), "newAuthKey": newAuthKey,
		"boxPublic": b64(32), "signPublic": b64(32),
		"encPrivateMaster": b64(136), "encPrivateRecovery": b64(136), "recoveryAuth": b64(32),
		"nextSignHash": b64(32), "encNextKey": b64(100), "encNextKeyRecovery": b64(100),
		"encPreviousKeys": b64(200), "encPreviousKeysRecovery": b64(200),
	}
}

// userColumns reads stored account columns that no endpoint returns.
func (s *testServer) userColumns(id, columns string, dest ...any) {
	s.t.Helper()
	if err := s.store.DB.QueryRow(`SELECT `+columns+` FROM users WHERE id = ?`, id).Scan(dest...); err != nil {
		s.t.Fatal(err)
	}
}

func TestSignupWithNextKey(t *testing.T) {
	s := newTestServer(t)
	for _, field := range []string{"nextSignHash", "encNextKey", "encNextKeyRecovery"} {
		body := withNextKey(signupBody("a@example.com", b64(32), s.setupCode))
		delete(body, field)
		if r := s.do("POST", "/auth/signup", "", body); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("without %s: %d %s", field, r.status, r.raw)
		}
	}
	body := withNextKey(signupBody("a@example.com", b64(32), s.setupCode))
	body["nextSignHash"] = b64(31)
	if r := s.do("POST", "/auth/signup", "", body); r.status != 400 {
		t.Fatalf("short hash: %d %s", r.status, r.raw)
	}
	body = withNextKey(signupBody("a@example.com", b64(32), s.setupCode))
	r := s.do("POST", "/auth/signup", "", body)
	if r.status != 200 {
		t.Fatalf("signup: %d %s", r.status, r.raw)
	}
	token := r.body["token"].(string)
	if me := s.do("GET", "/me", token, nil); me.body["nextSignHash"] != body["nextSignHash"] {
		t.Fatalf("me: %s", me.raw)
	}
	sec := s.secrets(token, body["authKey"].(string))
	if sec.status != 200 || sec.body["encNextKey"] != body["encNextKey"] || sec.body["encPreviousKeys"] != "" {
		t.Fatalf("secrets: %d %s", sec.status, sec.raw)
	}
	var recovery string
	s.userColumns(r.body["userId"].(string), "enc_next_key_recovery", &recovery)
	if recovery != body["encNextKeyRecovery"] {
		t.Fatal("recovery copy not stored")
	}
}

func TestNextKeyBootstrapOnce(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	if me := s.do("GET", "/me", a.token, nil); me.body["nextSignHash"] != "" {
		t.Fatalf("me before: %s", me.raw)
	}
	if r := s.login(a, "Phone"); r.body["encPreviousKeys"] != "" {
		t.Fatalf("login: %s", r.raw)
	}
	body := map[string]any{"authKey": b64(32), "nextSignHash": b64(32), "encNextKey": b64(100)}
	if r := s.do("POST", "/auth/next-key", a.token, body); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong key: %d %s", r.status, r.raw)
	}
	body["authKey"] = a.authKey
	for field, bad := range map[string]string{"nextSignHash": b64(31), "encNextKey": ""} {
		b := map[string]any{"authKey": a.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)}
		b[field] = bad
		if r := s.do("POST", "/auth/next-key", a.token, b); r.status != 400 {
			t.Fatalf("bad %s: %d %s", field, r.status, r.raw)
		}
	}
	if r := s.do("POST", "/auth/next-key", a.token, body); r.status != 204 {
		t.Fatalf("set: %d %s", r.status, r.raw)
	}
	again := map[string]any{"authKey": a.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)}
	if r := s.do("POST", "/auth/next-key", a.token, again); r.status != 409 || r.body["error"] != "already_set" {
		t.Fatalf("second: %d %s", r.status, r.raw)
	}
	if me := s.do("GET", "/me", a.token, nil); me.body["nextSignHash"] != body["nextSignHash"] {
		t.Fatalf("me after: %s", me.raw)
	}
	if r := s.secrets(a.token, a.authKey); r.body["encNextKey"] != body["encNextKey"] {
		t.Fatalf("secrets: %s", r.raw)
	}
}

func TestSecretsNeedPassword(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	if r := s.secrets("", a.authKey); r.status != 401 {
		t.Fatalf("no session: %d", r.status)
	}
	if r := s.secrets(a.token, b64(32)); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong key: %d %s", r.status, r.raw)
	}
	body := keysBody(a, b64(32))
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	r := s.secrets(a.token, body["newAuthKey"].(string))
	if r.status != 200 || r.body["encNextKey"] != body["encNextKey"] || r.body["encPreviousKeys"] != body["encPreviousKeys"] {
		t.Fatalf("secrets: %d %s", r.status, r.raw)
	}
}

func TestSecretsAndKeysRateLimited(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	bad := a
	bad.authKey = b64(32)
	attempts := []func() resp{
		func() resp { return s.secrets(a.token, bad.authKey) },
		func() resp {
			return s.do("POST", "/auth/next-key", a.token, map[string]any{"authKey": bad.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)})
		},
		func() resp { return s.do("POST", "/auth/keys", a.token, keysBody(bad, b64(32))) },
	}
	for i := 0; i < 10; i++ {
		if r := attempts[i%3](); r.status != 401 {
			t.Fatalf("attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	for i, try := range attempts {
		if r := try(); r.status != 429 || r.body["error"] != "rate_limited" {
			t.Fatalf("endpoint %d: %d %s", i, r.status, r.raw)
		}
	}
	// The budget is the login one.
	if r := s.login(a, "x"); r.status != 429 {
		t.Fatalf("login: %d", r.status)
	}
}

func TestReplaceKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	other := s.login(a, "Phone").body["token"].(string)
	b := s.signup("b@example.com")
	newKey := b64(32)

	wrong := keysBody(a, newKey)
	wrong["authKey"] = b64(32)
	if r := s.do("POST", "/auth/keys", a.token, wrong); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong key: %d %s", r.status, r.raw)
	}
	for field := range keysBody(a, newKey) {
		if field == "authKey" {
			continue
		}
		body := keysBody(a, newKey)
		body[field] = ""
		if r := s.do("POST", "/auth/keys", a.token, body); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("empty %s: %d %s", field, r.status, r.raw)
		}
	}
	for field, size := range map[string]int{"newKdfSalt": 16, "newAuthKey": 32, "boxPublic": 32, "signPublic": 32, "recoveryAuth": 32, "nextSignHash": 32} {
		for _, n := range []int{size - 1, size + 1} {
			body := keysBody(a, newKey)
			body[field] = b64(n)
			if r := s.do("POST", "/auth/keys", a.token, body); r.status != 400 || r.body["error"] != "bad_request" {
				t.Fatalf("%s of %d bytes: %d %s", field, n, r.status, r.raw)
			}
		}
	}
	if r := s.do("GET", "/me", other, nil); r.status != 200 {
		t.Fatalf("a refused replacement signed out a device: %d", r.status)
	}

	body := keysBody(a, newKey)
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/me", other, nil); r.status != 401 || r.body["error"] != "session_revoked" {
		t.Fatalf("other device: %d %s", r.status, r.raw)
	}
	me := s.do("GET", "/me", a.token, nil)
	if me.status != 200 || me.body["boxPublic"] != body["boxPublic"] || me.body["signPublic"] != body["signPublic"] || me.body["nextSignHash"] != body["nextSignHash"] {
		t.Fatalf("me: %d %s", me.status, me.raw)
	}
	var devs []any
	list := s.do("GET", "/devices", a.token, nil)
	if err := jsonUnmarshal(list.raw, &devs); err != nil || len(devs) != 1 {
		t.Fatalf("devices: %s", list.raw)
	}
	if r := s.do("GET", "/me", b.token, nil); r.status != 200 {
		t.Fatalf("another user was signed out: %d", r.status)
	}
	if r := s.login(a, "old"); r.status != 401 {
		t.Fatal("old key still works")
	}
	a.authKey = newKey
	r := s.login(a, "new")
	if r.status != 200 || r.body["encPrivateMaster"] != body["encPrivateMaster"] || r.body["encPreviousKeys"] != body["encPreviousKeys"] {
		t.Fatalf("login: %d %s", r.status, r.raw)
	}
	if p := s.do("POST", "/auth/prelogin", "", map[string]any{"email": a.email}); p.body["kdfSalt"] != body["newKdfSalt"] {
		t.Fatalf("salt: %s", p.raw)
	}
	var encRecovery, recoveryHash, nextRecovery, previousRecovery string
	s.userColumns(a.userID, "enc_private_recovery, recovery_auth_hash, enc_next_key_recovery, enc_previous_keys_recovery", &encRecovery, &recoveryHash, &nextRecovery, &previousRecovery)
	recovery, _ := base64.RawURLEncoding.DecodeString(body["recoveryAuth"].(string))
	if encRecovery != body["encPrivateRecovery"] || !secret.Verify(recovery, recoveryHash) || nextRecovery != body["encNextKeyRecovery"] || previousRecovery != body["encPreviousKeysRecovery"] {
		t.Fatal("recovery copies not replaced")
	}
}

func TestConcurrentGuessesStayWithinTheLimit(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	bad := a
	bad.authKey = b64(32)
	attempts := []func() resp{
		func() resp { return s.login(bad, "x") },
		func() resp { return s.secrets(a.token, bad.authKey) },
		func() resp {
			return s.do("POST", "/auth/next-key", a.token, map[string]any{"authKey": bad.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)})
		},
		func() resp { return s.do("POST", "/auth/keys", a.token, keysBody(bad, b64(32))) },
		func() resp {
			return s.do("POST", "/auth/password", a.token, map[string]any{"authKey": bad.authKey, "newKdfSalt": b64(16), "newAuthKey": b64(32), "newEncPrivateMaster": b64(136)})
		},
	}
	// Request bodies use the shared random source and t, both safe here.
	status := make(chan int, 30)
	start := make(chan struct{})
	for i := range cap(status) {
		go func() {
			<-start
			status <- attempts[i%len(attempts)]().status
		}()
	}
	close(start)
	verified := 0
	for range cap(status) {
		switch code := <-status; code {
		case 401:
			verified++
		case 429:
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if verified > 10 {
		t.Fatalf("%d guesses were checked, limit 10", verified)
	}
}

func TestReplaceKeysSamePasswordRefused(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	other := s.login(a, "Phone").body["token"].(string)
	if r := s.do("POST", "/auth/keys", a.token, keysBody(a, a.authKey)); r.status != 400 || r.body["error"] != "bad_request" {
		t.Fatalf("same password: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/me", other, nil); r.status != 200 {
		t.Fatalf("other device signed out: %d", r.status)
	}
}

func TestPasswordChangeRewrapsNextAndPrevious(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	change := func(extra map[string]any) (resp, string) {
		newKey := b64(32)
		body := map[string]any{"authKey": a.authKey, "newKdfSalt": b64(16), "newAuthKey": newKey, "newEncPrivateMaster": b64(136)}
		for k, v := range extra {
			body[k] = v
		}
		return s.do("POST", "/auth/password", a.token, body), newKey
	}
	refused := func(name string, extra map[string]any) {
		t.Helper()
		if r, _ := change(extra); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	accepted := func(extra map[string]any) {
		t.Helper()
		r, newKey := change(extra)
		if r.status != 204 {
			t.Fatalf("change: %d %s", r.status, r.raw)
		}
		a.authKey = newKey
	}
	refused("next without a next key", map[string]any{"newEncNextKey": b64(100)})
	refused("previous without previous keys", map[string]any{"newEncPreviousKeys": b64(200)})

	if r := s.do("POST", "/auth/next-key", a.token, map[string]any{"authKey": a.authKey, "nextSignHash": b64(32), "encNextKey": b64(100)}); r.status != 204 {
		t.Fatalf("next key: %d %s", r.status, r.raw)
	}
	refused("next key missing", nil)
	refused("previous without previous keys", map[string]any{"newEncNextKey": b64(100), "newEncPreviousKeys": b64(200)})
	refused("malformed next key", map[string]any{"newEncNextKey": "!!"})
	next := b64(100)
	accepted(map[string]any{"newEncNextKey": next})
	if r := s.secrets(a.token, a.authKey); r.body["encNextKey"] != next || r.body["encPreviousKeys"] != "" {
		t.Fatalf("secrets: %s", r.raw)
	}

	body := keysBody(a, b64(32))
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	a.authKey = body["newAuthKey"].(string)
	refused("previous keys missing", map[string]any{"newEncNextKey": b64(100)})
	refused("next key missing", map[string]any{"newEncPreviousKeys": b64(200)})
	next, previous := b64(100), b64(200)
	accepted(map[string]any{"newEncNextKey": next, "newEncPreviousKeys": previous})
	if r := s.secrets(a.token, a.authKey); r.body["encNextKey"] != next || r.body["encPreviousKeys"] != previous {
		t.Fatalf("secrets: %s", r.raw)
	}
}

func TestPasswordChangeRateLimited(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	change := func(authKey string, newKdfSalt string) resp {
		return s.do("POST", "/auth/password", a.token, map[string]any{"authKey": authKey, "newKdfSalt": newKdfSalt, "newAuthKey": b64(32), "newEncPrivateMaster": b64(136)})
	}
	// Only wrong keys count: these are refused for another reason.
	for i := 0; i < 10; i++ {
		if r := change(a.authKey, ""); r.status != 400 {
			t.Fatalf("malformed %d: %d %s", i, r.status, r.raw)
		}
	}
	for i := 0; i < 10; i++ {
		if r := change(b64(32), b64(16)); r.status != 401 || r.body["error"] != "bad_credentials" {
			t.Fatalf("attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	if r := change(a.authKey, b64(16)); r.status != 429 || r.body["error"] != "rate_limited" {
		t.Fatalf("11th attempt: %d %s", r.status, r.raw)
	}
	if r := s.login(a, "x"); r.status != 429 {
		t.Fatalf("login shares the budget: %d", r.status)
	}
}

func TestReplaceKeysWithKeyring(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	other := s.login(a, "Phone").body["token"].(string)
	keyring := func(token string) resp { return s.do("GET", "/me/keyring", token, nil) }

	// No keyring yet: none is needed, and a sent one must be version 1.
	stale := keysBody(a, b64(32))
	stale["keyring"] = map[string]any{"version": 2, "data": b64(40)}
	if r := s.do("POST", "/auth/keys", a.token, stale); r.status != 409 || r.body["error"] != "stale" {
		t.Fatalf("version 2 with none stored: %d %s", r.status, r.raw)
	}
	for _, bad := range []map[string]any{{"version": 0, "data": b64(40)}, {"version": 1, "data": ""}, {"version": 1, "data": "not base64!"}} {
		body := keysBody(a, b64(32))
		body["keyring"] = bad
		if r := s.do("POST", "/auth/keys", a.token, body); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("keyring %v: %d %s", bad, r.status, r.raw)
		}
	}

	// A stored keyring: the replacement must carry its next version.
	if r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 0, "data": b64(10)}); r.status != 200 {
		t.Fatalf("put: %d %s", r.status, r.raw)
	}
	before := s.do("GET", "/me", a.token, nil).raw
	again := keysBody(a, b64(32))
	again["keyring"] = map[string]any{"version": 1, "data": b64(40)}
	for _, body := range []map[string]any{keysBody(a, b64(32)), again} {
		if r := s.do("POST", "/auth/keys", a.token, body); r.status != 409 || r.body["error"] != "stale" {
			t.Fatalf("stale keyring: %d %s", r.status, r.raw)
		}
	}
	// Nothing changed: same keys, same password, other devices signed in.
	if r := s.do("GET", "/me", a.token, nil); string(r.raw) != string(before) {
		t.Fatalf("keys changed: %s", r.raw)
	}
	if r := s.do("GET", "/me", other, nil); r.status != 200 {
		t.Fatalf("a refused replacement signed out a device: %d", r.status)
	}
	if r := keyring(a.token); r.body["version"].(float64) != 1 {
		t.Fatalf("keyring changed: %s", r.raw)
	}

	body := keysBody(a, b64(32))
	data := b64(300)
	body["keyring"] = map[string]any{"version": 2, "data": data}
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		t.Fatalf("replace: %d %s", r.status, r.raw)
	}
	if r := keyring(a.token); r.body["version"].(float64) != 2 || r.body["data"] != data {
		t.Fatalf("keyring: %s", r.raw)
	}
	if me := s.do("GET", "/me", a.token, nil); me.body["signPublic"] != body["signPublic"] {
		t.Fatalf("me: %s", me.raw)
	}
	// It is the stored keyring from now on.
	if r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 2, "data": b64(10)}); r.status != 200 {
		t.Fatalf("put after: %d %s", r.status, r.raw)
	}
}
