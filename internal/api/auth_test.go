package api

import (
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/config"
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
	if r.status != 403 || r.body["error"] != "signup_closed" {
		t.Fatalf("invite mode: %d %s", r.status, r.raw)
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
