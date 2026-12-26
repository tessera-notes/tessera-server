package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// signupNext creates an account that commits a next key at sign-up and
// returns it with that commitment.
func (s *testServer) signupNext(email string) (account, string) {
	s.t.Helper()
	key := b64(32)
	n, _ := s.store.UserCount()
	code := ""
	if n == 0 {
		code = s.setupCode
	}
	body := withNextKey(signupBody(email, key, code))
	r := s.do("POST", "/auth/signup", "", body)
	if r.status != 200 {
		s.t.Fatalf("signup %s: %d %s", email, r.status, r.raw)
	}
	return account{email: email, authKey: key, token: r.body["token"].(string), userID: r.body["userId"].(string), deviceID: r.body["deviceId"].(string)}, body["nextSignHash"].(string)
}

// regKeys are an account's registered public keys and next-key commitment.
type regKeys struct{ box, sign, next string }

func (s *testServer) registered(a account) regKeys {
	s.t.Helper()
	var k regKeys
	s.userColumns(a.userID, "box_public, sign_public, next_sign_hash", &k.box, &k.sign, &k.next)
	return k
}

// replaceKeys registers new account keys, as after a lost device, and
// returns them. The caller's session survives.
func (s *testServer) replaceKeys(a *account) regKeys {
	s.t.Helper()
	body := keysBody(*a, b64(32))
	if r := s.do("POST", "/auth/keys", a.token, body); r.status != 204 {
		s.t.Fatalf("replace keys: %d %s", r.status, r.raw)
	}
	a.authKey = body["newAuthKey"].(string)
	return s.registered(*a)
}

// commitNextKey registers a first next key for an account without one.
func (s *testServer) commitNextKey(a account) string {
	s.t.Helper()
	h := b64(32)
	if r := s.do("POST", "/auth/next-key", a.token, map[string]any{"authKey": a.authKey, "nextSignHash": h, "encNextKey": b64(100)}); r.status != 204 {
		s.t.Fatalf("next key: %d %s", r.status, r.raw)
	}
	return h
}

// latestKeys returns the keys of the user's newest record in the chain.
func (s *testServer) latestKeys(a account, vault, userID string) (box, sign string) {
	s.t.Helper()
	k := s.do("GET", "/vaults/"+vault+"/keys", a.token, nil)
	for _, m := range k.body["membership"].([]any) {
		rec := m.(map[string]any)["record"].(map[string]any)
		if rec["userId"] == userID {
			box, sign = rec["boxPublic"].(string), rec["signPublic"].(string)
		}
	}
	return box, sign
}

// keyChangeRecord is a key-change request naming k.
func keyChangeRecord(vault, userID, kind string, k regKeys) map[string]any {
	r := map[string]any{"vaultId": vault, "userId": userID, "kind": kind, "oldSignPublic": b64(32), "at": time.Now().UnixMilli()}
	if kind == "rekey" {
		r["nextSignPublic"], r["newBoxPublic"], r["newSignPublic"], r["newNextSignHash"], r["reason"] = b64(32), k.box, k.sign, k.next, "lost-device"
	} else {
		r["nextSignHash"] = k.next
	}
	return r
}

func keyChangeBody(vault, userID, kind string, k regKeys) map[string]any {
	return map[string]any{"kind": kind, "record": keyChangeRecord(vault, userID, kind, k), "signature": b64(64)}
}

func (s *testServer) postKeyChange(a account, vault string, body map[string]any) resp {
	s.t.Helper()
	return s.do("POST", "/vaults/"+vault+"/key-changes", a.token, body)
}

func (s *testServer) keyChanges(a account, vault string) []map[string]any {
	s.t.Helper()
	r := s.do("GET", "/vaults/"+vault+"/key-changes", a.token, nil)
	if r.status != 200 {
		s.t.Fatalf("list key changes: %d %s", r.status, r.raw)
	}
	var l []map[string]any
	jsonUnmarshal(r.raw, &l)
	return l
}

// rekeyRecord is a rekey membership record for userID naming k, with the
// member's request embedded.
func rekeyRecord(vault string, version int, userID, role string, k regKeys) map[string]any {
	return map[string]any{"vaultId": vault, "version": version, "prev": b64(32), "op": "rekey", "userId": userID, "role": role,
		"boxPublic": k.box, "signPublic": k.sign, "nextSignHash": k.next,
		"request": map[string]any{"record": keyChangeRecord(vault, userID, "rekey", k), "signature": b64(64)}}
}

// commitNextRecord is a commit-next membership record.
func commitNextRecord(vault string, version int, userID, role, box, sign, next string) map[string]any {
	return map[string]any{"vaultId": vault, "version": version, "prev": b64(32), "op": "commit-next", "userId": userID, "role": role,
		"boxPublic": box, "signPublic": sign, "nextSignHash": next}
}

// withRequest embeds in a commit-next record the member's request that
// matches it.
func withRequest(rec map[string]any) map[string]any {
	r := keyChangeRecord(rec["vaultId"].(string), rec["userId"].(string), "commit-next", regKeys{next: rec["nextSignHash"].(string)})
	r["oldSignPublic"] = rec["signPublic"]
	rec["request"] = map[string]any{"record": r, "signature": b64(64)}
	return rec
}

func (s *testServer) postRecord(a account, vault string, rec map[string]any) resp {
	s.t.Helper()
	return s.do("POST", "/vaults/"+vault+"/membership", a.token, map[string]any{"version": rec["version"], "record": rec, "signature": b64(64)})
}

func TestKeyChangeRequestLifecycle(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	d := s.signup("d@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	if r := s.acceptInvite(c, s.mustInvite(a, v, "reader")); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	nb := s.replaceKeys(&b)

	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("empty list: %v", l)
	}
	if r := s.postKeyChange(d, v, keyChangeBody(v, d.userID, "rekey", s.registered(d))); r.status != 404 {
		t.Fatalf("stranger post: %d %s", r.status, r.raw)
	}
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "rekey", s.registered(c))); r.status != 403 || r.body["error"] != "forbidden" {
		t.Fatalf("pending post: %d %s", r.status, r.raw)
	}
	if r := s.postKeyChange(a, v, keyChangeBody(v, a.userID, "rekey", s.registered(a))); r.status != 403 || r.body["error"] != "forbidden" {
		t.Fatalf("owner post: %d %s", r.status, r.raw)
	}

	first := keyChangeBody(v, b.userID, "rekey", nb)
	if r := s.postKeyChange(b, v, first); r.status != 204 {
		t.Fatalf("post: %d %s", r.status, r.raw)
	}
	l := s.keyChanges(a, v)
	if len(l) != 1 || l[0]["userId"] != b.userID || l[0]["kind"] != "rekey" || l[0]["signature"] != first["signature"] || l[0]["created"] == nil {
		t.Fatalf("list: %v", l)
	}
	if rec := l[0]["record"].(map[string]any); rec["newSignPublic"] != nb.sign || rec["oldSignPublic"] != first["record"].(map[string]any)["oldSignPublic"] {
		t.Fatalf("record not stored as sent: %v", rec)
	}
	if r := s.do("GET", "/vaults/"+v+"/key-changes", b.token, nil); r.status != 403 || r.body["error"] != "forbidden" {
		t.Fatalf("member list: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/vaults/"+v+"/key-changes", d.token, nil); r.status != 404 {
		t.Fatalf("stranger list: %d", r.status)
	}

	// a later request replaces the earlier one
	second := keyChangeBody(v, b.userID, "rekey", nb)
	if r := s.postKeyChange(b, v, second); r.status != 204 {
		t.Fatalf("second post: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 1 || l[0]["signature"] != second["signature"] {
		t.Fatalf("replaced: %v", l)
	}

	if r := s.do("DELETE", "/vaults/"+v+"/key-changes/"+b.userID, b.token, nil); r.status != 403 {
		t.Fatalf("member delete: %d", r.status)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/key-changes/"+b.userID, d.token, nil); r.status != 404 {
		t.Fatalf("stranger delete: %d", r.status)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/key-changes/"+b.userID, a.token, nil); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/key-changes/"+b.userID, a.token, nil); r.status != 404 || r.body["error"] != "not_found" {
		t.Fatalf("delete again: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("after delete: %v", l)
	}

	// appending the rekey clears the request in the same step
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "rekey", nb)); r.status != 204 {
		t.Fatalf("post again: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, rekeyRecord(v, 3, b.userID, "editor", nb)); r.status != 204 {
		t.Fatalf("rekey: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("rekey left the request: %v", l)
	}

	// and so does a commit-next
	s.mustMembership(a, v, 4, "add", c.userID, "reader")
	nc := s.commitNextKey(c)
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "commit-next", regKeys{next: nc})); r.status != 204 {
		t.Fatalf("commit-next post: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 1 || l[0]["kind"] != "commit-next" {
		t.Fatalf("commit-next listed: %v", l)
	}
	box, sign := keysOf(c.userID)
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 5, c.userID, "reader", box, sign, nc))); r.status != 204 {
		t.Fatalf("commit-next: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("commit-next left the request: %v", l)
	}

	// removing the member drops its request too
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "rekey", nb)); r.status != 204 {
		t.Fatalf("post before remove: %d %s", r.status, r.raw)
	}
	rm := memRecord(v, 6, "remove", b.userID, "editor")
	rm["boxPublic"], rm["signPublic"] = nb.box, nb.sign
	if r := s.postRecord(a, v, rm); r.status != 204 {
		t.Fatalf("remove: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("remove left the request: %v", l)
	}
}

func TestKeyChangeRequestMustNameRegisteredKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	w := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	s.addMember(a, v, 3, c, "reader")
	nb := s.replaceKeys(&b)
	for name, mut := range map[string]func(map[string]any){
		"kind differs":      func(m map[string]any) { m["kind"] = "commit-next" },
		"unknown kind":      func(m map[string]any) { m["kind"] = "swap"; m["record"].(map[string]any)["kind"] = "swap" },
		"other user":        func(m map[string]any) { m["record"].(map[string]any)["userId"] = c.userID },
		"other vault":       func(m map[string]any) { m["record"].(map[string]any)["vaultId"] = w },
		"box not current":   func(m map[string]any) { m["record"].(map[string]any)["newBoxPublic"] = b64(32) },
		"sign not current":  func(m map[string]any) { m["record"].(map[string]any)["newSignPublic"] = b64(32) },
		"next not current":  func(m map[string]any) { m["record"].(map[string]any)["newNextSignHash"] = b64(32) },
		"no next key named": func(m map[string]any) { delete(m["record"].(map[string]any), "nextSignPublic") },
		"bad old key":       func(m map[string]any) { m["record"].(map[string]any)["oldSignPublic"] = b64(16) },
		"bad signature":     func(m map[string]any) { m["signature"] = b64(32) },
		"record not object": func(m map[string]any) { m["record"] = "x" },
	} {
		body := keyChangeBody(v, b.userID, "rekey", nb)
		mut(body)
		if r := s.postKeyChange(b, v, body); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// keys from before the replacement are not the registered ones
	old := regKeys{}
	old.box, old.sign = keysOf(b.userID)
	old.next = b64(32)
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "rekey", old)); r.status != 400 {
		t.Fatalf("old keys: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 0 {
		t.Fatalf("refused requests stored: %v", l)
	}

	// commit-next names the registered commitment, and needs one
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "commit-next", regKeys{next: ""})); r.status != 400 {
		t.Fatalf("commit-next without a registered key: %d %s", r.status, r.raw)
	}
	nc := s.commitNextKey(c)
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "commit-next", regKeys{next: b64(32)})); r.status != 400 {
		t.Fatalf("commit-next other hash: %d %s", r.status, r.raw)
	}
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "commit-next", regKeys{next: nc})); r.status != 204 {
		t.Fatalf("commit-next: %d %s", r.status, r.raw)
	}
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "rekey", nb)); r.status != 204 {
		t.Fatalf("good rekey after failures: %d %s", r.status, r.raw)
	}
	if l := s.keyChanges(a, v); len(l) != 2 {
		t.Fatalf("two requests: %v", l)
	}
}

// Owner devices accept key changes on this notice instead of waiting for
// their next poll. It carries the unchanged headSeq.
func TestKeyChangeEventPublished(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	s.addMember(a, v, 2, b, "editor")
	s.commit(a, v, change(b64(16), 0, nil))
	nb := s.replaceKeys(&b)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/api/v1/ws?token="+a.token, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err := wsjson.Write(ctx, c, map[string]any{"subscribe": []string{v}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "rekey", nb)); r.status != 204 {
		t.Fatalf("post: %d %s", r.status, r.raw)
	}
	readCtx, cancel2 := context.WithTimeout(ctx, time.Second)
	defer cancel2()
	var msg map[string]any
	if err := wsjson.Read(readCtx, c, &msg); err != nil {
		t.Fatal(err)
	}
	if msg["vaultId"] != v || msg["seq"] != float64(1) || msg["event"] != "key-change" {
		t.Fatalf("got %v", msg)
	}
}
