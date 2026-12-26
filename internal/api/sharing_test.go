package api

import (
	"testing"
)

// memRecord builds a later-version membership record.
func memRecord(vault string, version int, op, userID, role string) map[string]any {
	box, sign := keysOf(userID)
	return map[string]any{"vaultId": vault, "version": version, "prev": b64(32), "op": op, "userId": userID, "role": role, "boxPublic": box, "signPublic": sign}
}

func (s *testServer) appendMembership(a account, vault string, version int, op, userID, role string) resp {
	s.t.Helper()
	return s.do("POST", "/vaults/"+vault+"/membership", a.token, map[string]any{
		"version": version, "record": memRecord(vault, version, op, userID, role), "signature": b64(64)})
}

func (s *testServer) mustMembership(a account, vault string, version int, op, userID, role string) {
	s.t.Helper()
	if r := s.appendMembership(a, vault, version, op, userID, role); r.status != 204 {
		s.t.Fatalf("membership %s v%d: %d %s", op, version, r.status, r.raw)
	}
}

func TestAppendMembershipNeedsOwnerAndNextVersion(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	if r := s.appendMembership(b, v, 3, "add", c.userID, "reader"); r.status != 403 || r.body["error"] != "forbidden" {
		t.Fatalf("editor append: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(c, v, 3, "add", c.userID, "reader"); r.status != 404 {
		t.Fatalf("stranger append: %d", r.status)
	}
	if r := s.appendMembership(a, v, 4, "add", c.userID, "reader"); r.status != 409 || r.body["error"] != "stale" {
		t.Fatalf("version gap: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(a, v, 2, "add", c.userID, "reader"); r.status != 409 || r.body["error"] != "stale" {
		t.Fatalf("repeat version: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(a, v, 3, "add", b.userID, "reader"); r.status != 409 || r.body["error"] != "already_member" {
		t.Fatalf("already member: %d %s", r.status, r.raw)
	}
	bad := memRecord(v, 3, "add", c.userID, "reader")
	bad["vaultId"] = b64(16)
	if r := s.do("POST", "/vaults/"+v+"/membership", a.token, map[string]any{"version": 3, "record": bad, "signature": b64(64)}); r.status != 400 {
		t.Fatalf("other vault: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/membership", a.token, map[string]any{"version": 4, "record": memRecord(v, 3, "add", c.userID, "reader"), "signature": b64(64)}); r.status != 400 {
		t.Fatalf("version mismatch: %d", r.status)
	}
	if r := s.appendMembership(a, v, 3, "add", c.userID, "owner"); r.status != 400 {
		t.Fatalf("add owner: %d", r.status)
	}
	if r := s.appendMembership(a, v, 3, "remove", a.userID, "owner"); r.status != 400 {
		t.Fatalf("remove owner: %d", r.status)
	}
	if r := s.appendMembership(a, v, 3, "frobnicate", c.userID, "reader"); r.status != 400 {
		t.Fatalf("unknown op: %d", r.status)
	}
}

func TestAddRoleRemoveTransferUpdateEnforcement(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "reader")
	res := s.commit(b, v, change(b64(16), 0, nil))
	if res[0]["ok"] != false || res[0]["error"] != "forbidden" {
		t.Fatalf("reader commit: %v", res)
	}
	s.mustMembership(a, v, 3, "role", b.userID, "editor")
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["ok"] != true {
		t.Fatalf("editor commit: %v", res)
	}
	if r := s.appendMembership(a, v, 4, "role", b.userID, "owner"); r.status != 400 {
		t.Fatalf("role owner: %d", r.status)
	}
	s.mustMembership(a, v, 4, "transfer", b.userID, "owner")
	if r := s.appendMembership(a, v, 5, "role", b.userID, "reader"); r.status != 403 {
		t.Fatalf("old owner append: %d", r.status)
	}
	list := s.do("GET", "/vaults", a.token, nil)
	var vs []map[string]any
	jsonUnmarshal(list.raw, &vs)
	if vs[0]["role"] != "editor" {
		t.Fatalf("old owner role: %s", list.raw)
	}
	if res := s.commit(a, v, change(b64(16), 0, nil)); res[0]["ok"] != true {
		t.Fatalf("old owner is editor: %v", res)
	}
	genesis := s.do("GET", "/vaults/"+v+"/keys", b.token, nil).body["membership"].([]any)[0].(map[string]any)["record"].(map[string]any)
	rm := memRecord(v, 5, "remove", a.userID, "editor")
	rm["boxPublic"], rm["signPublic"] = genesis["boxPublic"], genesis["signPublic"]
	if r := s.do("POST", "/vaults/"+v+"/membership", b.token, map[string]any{"version": 5, "record": rm, "signature": b64(64)}); r.status != 204 {
		t.Fatalf("remove old owner: %d %s", r.status, r.raw)
	}
	wrong := memRecord(v, 6, "remove", b.userID, "owner")
	if r := s.do("POST", "/vaults/"+v+"/membership", b.token, map[string]any{"version": 6, "record": wrong, "signature": b64(64)}); r.status != 400 {
		t.Fatalf("remove owner: %d", r.status)
	}
	for _, p := range []string{"/keys", "/changes?since=0", "/blobs/" + b64(16)} {
		if r := s.do("GET", "/vaults/"+v+p, a.token, nil); r.status != 404 {
			t.Fatalf("removed %s: %d", p, r.status)
		}
	}
	if r := s.do("PUT", "/vaults/"+v+"/blobs/"+b64(16), a.token, []byte("x")); r.status != 404 {
		t.Fatalf("removed put: %d", r.status)
	}
	if k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil); k.status != 200 {
		t.Fatalf("new owner keys: %d", k.status)
	}
	if len(s.do("GET", "/vaults/"+v+"/keys", b.token, nil).body["membership"].([]any)) != 5 {
		t.Fatal("membership chain should have 5 records")
	}
}

func TestRemoveDeletesEnvelopesAndGrants(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	s.putGrant(a, v, b.userID, 1)
	s.mustMembership(a, v, 3, "remove", b.userID, "editor")
	for _, tbl := range []string{"envelopes", "grants"} {
		var n int
		if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM `+tbl+` WHERE vault_id = ? AND user_id = ?`, v, b.userID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s left after remove: %d %v", tbl, n, err)
		}
	}
	s.addMember(a, v, 4, b, "reader")
	k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil)
	if len(k.body["envelopes"].([]any)) != 1 || len(k.body["grants"].([]any)) != 0 {
		t.Fatalf("after re-add only the new self-sealed envelope remains: %s", k.raw)
	}
}

func (s *testServer) putGrant(a account, vault, userID string, epochs ...int) resp {
	s.t.Helper()
	envs := []map[string]any{}
	for _, e := range epochs {
		envs = append(envs, map[string]any{"epoch": e, "sealed": b64(80)})
	}
	r := s.do("POST", "/vaults/"+vault+"/grants", a.token, map[string]any{
		"userId": userID, "record": map[string]any{"vaultId": vault, "userId": userID, "membershipVersion": 2, "envelopeHashes": map[string]any{}}, "signature": b64(64), "envelopes": envs})
	if r.status != 204 {
		s.t.Fatalf("grant: %d %s", r.status, r.raw)
	}
	return r
}

func epochBody(vault string, epoch int, envs ...map[string]any) map[string]any {
	return map[string]any{"epoch": epoch, "record": map[string]any{"vaultId": vault, "epoch": epoch, "members": []string{}, "envelopeHashes": map[string]any{}, "membershipVersion": 1},
		"signature": b64(64), "envelopes": envs}
}

func TestAppendEpochNeedsNextNumber(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	env := func(u string) map[string]any { return map[string]any{"userId": u, "sealed": b64(80)} }
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 3, env(a.userID))); r.status != 409 || r.body["error"] != "stale" {
		t.Fatalf("gap: %d %s", r.status, r.raw)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 1, env(a.userID))); r.status != 409 {
		t.Fatalf("repeat: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", b.token, epochBody(v, 2, env(b.userID))); r.status != 403 {
		t.Fatalf("editor: %d", r.status)
	}
	other := epochBody(b64(16), 2, env(a.userID))
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, other); r.status != 400 {
		t.Fatalf("other vault: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 2, env(b64(16)))); r.status != 400 {
		t.Fatalf("envelope for non member: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 2, env(a.userID), env(b.userID))); r.status != 204 {
		t.Fatalf("epoch 2: %d %s", r.status, r.raw)
	}
	k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil)
	if len(k.body["epochs"].([]any)) != 2 || len(k.body["envelopes"].([]any)) != 2 {
		t.Fatalf("keys: %s", k.raw)
	}
	if res := s.commit(a, v, func() map[string]any { c := change(b64(16), 0, nil); c["epoch"] = 2; return c }()); res[0]["ok"] != true {
		t.Fatalf("commit at epoch 2: %v", res)
	}
}

func TestGrantReplacesEnvelopesForThatUser(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 2, map[string]any{"userId": a.userID, "sealed": b64(80)})); r.status != 204 {
		t.Fatalf("epoch 2: %d", r.status)
	}
	s.putGrant(a, v, b.userID, 1, 2)
	first := s.do("GET", "/vaults/"+v+"/keys", b.token, nil)
	grants := first.body["grants"].([]any)
	envs := first.body["envelopes"].([]any)
	if len(grants) != 1 || len(envs) != 2 || grants[0].(map[string]any)["record"].(map[string]any)["userId"] != b.userID || grants[0].(map[string]any)["signature"] == nil {
		t.Fatalf("keys: %s", first.raw)
	}
	s.putGrant(a, v, b.userID, 1)
	second := s.do("GET", "/vaults/"+v+"/keys", b.token, nil)
	if len(second.body["grants"].([]any)) != 1 || len(second.body["envelopes"].([]any)) != 2 {
		t.Fatalf("replace: %s", second.raw)
	}
	if second.body["envelopes"].([]any)[0].(map[string]any)["sealed"] == envs[0].(map[string]any)["sealed"] {
		t.Fatal("epoch 1 envelope not replaced")
	}
	if second.body["envelopes"].([]any)[1].(map[string]any)["sealed"] != envs[1].(map[string]any)["sealed"] {
		t.Fatal("epoch 2 envelope should be untouched")
	}
	owner := s.do("GET", "/vaults/"+v+"/keys", a.token, nil)
	if len(owner.body["grants"].([]any)) != 0 || len(owner.body["envelopes"].([]any)) != 2 {
		t.Fatalf("owner keys: %s", owner.raw)
	}
	body := func(u string, ep int) map[string]any {
		return map[string]any{"userId": u, "record": map[string]any{"vaultId": v, "userId": u}, "signature": b64(64), "envelopes": []map[string]any{{"epoch": ep, "sealed": b64(80)}}}
	}
	if r := s.do("POST", "/vaults/"+v+"/grants", b.token, body(b.userID, 1)); r.status != 403 {
		t.Fatalf("non owner: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/grants", a.token, body(c.userID, 1)); r.status != 404 {
		t.Fatalf("non member: %d", r.status)
	}
	if r := s.do("POST", "/vaults/"+v+"/grants", a.token, body(b.userID, 9)); r.status != 400 {
		t.Fatalf("unknown epoch: %d", r.status)
	}
}

func TestMembersListShowsEmailsAndStatus(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	r := s.do("GET", "/vaults/"+v+"/members", b.token, nil)
	var ms []map[string]any
	jsonUnmarshal(r.raw, &ms)
	if r.status != 200 || len(ms) != 2 {
		t.Fatalf("members: %d %s", r.status, r.raw)
	}
	got := map[string][]any{}
	for _, m := range ms {
		got[m["userId"].(string)] = []any{m["email"], m["role"], m["status"]}
	}
	if x := got[a.userID]; x[0] != "a@example.com" || x[1] != "owner" || x[2] != "active" {
		t.Fatalf("owner: %v", x)
	}
	if x := got[b.userID]; x[0] != "b@example.com" || x[1] != "editor" || x[2] != "active" {
		t.Fatalf("editor: %v", x)
	}
	if r := s.do("GET", "/vaults/"+v+"/members", c.token, nil); r.status != 404 {
		t.Fatalf("stranger: %d", r.status)
	}
	// an accepted invite shows pending and cannot write
	if r := s.acceptInvite(c, s.mustInvite(a, v, "editor")); r.status != 204 {
		t.Fatalf("accept: %d", r.status)
	}
	r = s.do("GET", "/vaults/"+v+"/members", a.token, nil)
	jsonUnmarshal(r.raw, &ms)
	found := false
	for _, m := range ms {
		if m["userId"] == c.userID && m["status"] == "pending" && m["role"] == "editor" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending missing: %s", r.raw)
	}
	list := s.do("GET", "/vaults", c.token, nil)
	var vs []map[string]any
	jsonUnmarshal(list.raw, &vs)
	if len(vs) != 1 || vs[0]["status"] != "pending" || vs[0]["role"] != "editor" {
		t.Fatalf("pending list: %s", list.raw)
	}
	if res := s.commit(c, v, change(b64(16), 0, nil)); res[0]["error"] != "forbidden" {
		t.Fatalf("pending commit: %v", res)
	}
	if r := s.do("PUT", "/vaults/"+v+"/blobs/"+b64(16), c.token, []byte("x")); r.status != 403 {
		t.Fatalf("pending blob: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/keys", c.token, nil); r.status != 200 {
		t.Fatalf("pending keys: %d", r.status)
	}
	s.mustMembership(a, v, 3, "add", c.userID, "editor")
	list = s.do("GET", "/vaults", c.token, nil)
	jsonUnmarshal(list.raw, &vs)
	if vs[0]["status"] != "active" || vs[0]["role"] != "editor" {
		t.Fatalf("activated: %s", list.raw)
	}
}

func TestCreateBindsNextSignHash(t *testing.T) {
	s := newTestServer(t)
	a, na := s.signupNext("a@example.com")
	b := s.signup("b@example.com")
	create := func(u account, next any) resp {
		body := vaultBody(b64(16), u.userID)
		if next != nil {
			body["membership"].(map[string]any)["record"].(map[string]any)["nextSignHash"] = next
		}
		return s.do("POST", "/vaults", u.token, body)
	}
	for name, next := range map[string]any{"absent": nil, "empty": "", "other": b64(32)} {
		if r := create(a, next); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s commitment: %d %s", name, r.status, r.raw)
		}
	}
	if r := create(a, na); r.status != 200 {
		t.Fatalf("registered commitment: %d %s", r.status, r.raw)
	}
	if r := create(b, b64(32)); r.status != 400 {
		t.Fatalf("commitment without a registered one: %d %s", r.status, r.raw)
	}
	for name, next := range map[string]any{"absent": nil, "empty": ""} {
		if r := create(b, next); r.status != 200 {
			t.Fatalf("no commitment, %s: %d %s", name, r.status, r.raw)
		}
	}
}

func TestRekeyMustNameRegisteredKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	d := s.signup("d@example.com")
	v := s.createVault(a)
	w := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	if r := s.acceptInvite(c, s.mustInvite(a, v, "reader")); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	nb := s.replaceKeys(&b)
	nc := s.replaceKeys(&c)
	nd := s.replaceKeys(&d)
	req := func(m map[string]any) map[string]any { return m["request"].(map[string]any)["record"].(map[string]any) }
	for name, mut := range map[string]func(map[string]any){
		"box not registered":    func(m map[string]any) { m["boxPublic"] = b64(32) },
		"sign not registered":   func(m map[string]any) { m["signPublic"] = b64(32) },
		"next not registered":   func(m map[string]any) { m["nextSignHash"] = b64(32) },
		"no next":               func(m map[string]any) { delete(m, "nextSignHash") },
		"role changed":          func(m map[string]any) { m["role"] = "reader" },
		"no request":            func(m map[string]any) { delete(m, "request") },
		"request unsigned":      func(m map[string]any) { m["request"].(map[string]any)["signature"] = "" },
		"request other user":    func(m map[string]any) { req(m)["userId"] = d.userID },
		"request other vault":   func(m map[string]any) { req(m)["vaultId"] = w },
		"request commit-next":   func(m map[string]any) { req(m)["kind"] = "commit-next" },
		"request other box":     func(m map[string]any) { req(m)["newBoxPublic"] = b64(32) },
		"request other sign":    func(m map[string]any) { req(m)["newSignPublic"] = b64(32) },
		"request other next":    func(m map[string]any) { req(m)["newNextSignHash"] = b64(32) },
		"request not an object": func(m map[string]any) { m["request"].(map[string]any)["record"] = 7 },
	} {
		rec := rekeyRecord(v, 3, b.userID, "editor", nb)
		mut(rec)
		if r := s.postRecord(a, v, rec); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// keys from before the replacement
	old := nb
	old.box, old.sign = keysOf(b.userID)
	if r := s.postRecord(a, v, rekeyRecord(v, 3, b.userID, "editor", old)); r.status != 400 {
		t.Fatalf("old keys: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, rekeyRecord(v, 3, c.userID, "reader", nc)); r.status != 400 {
		t.Fatalf("pending target: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, rekeyRecord(v, 3, d.userID, "editor", nd)); r.status != 400 {
		t.Fatalf("not a member: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(b, v, rekeyRecord(v, 3, b.userID, "editor", nb)); r.status != 403 {
		t.Fatalf("member rekeys itself: %d %s", r.status, r.raw)
	}
	good := rekeyRecord(v, 3, b.userID, "editor", nb)
	if r := s.postRecord(a, v, good); r.status != 204 {
		t.Fatalf("rekey: %d %s", r.status, r.raw)
	}
	chain := s.do("GET", "/vaults/"+v+"/keys", b.token, nil).body["membership"].([]any)
	stored := chain[len(chain)-1].(map[string]any)["record"].(map[string]any)
	if stored["op"] != "rekey" || stored["request"].(map[string]any)["signature"] != good["request"].(map[string]any)["signature"] {
		t.Fatalf("stored: %v", stored)
	}
	if role, _ := s.memberRow(v, b.userID); role != "editor" {
		t.Fatalf("role after rekey: %s", role)
	}
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["ok"] != true {
		t.Fatalf("commit after rekey: %v", res)
	}
}

func (s *testServer) memberRow(vault, userID string) (role, status string) {
	s.t.Helper()
	if err := s.store.DB.QueryRow(`SELECT role, status FROM members WHERE vault_id = ? AND user_id = ?`, vault, userID).Scan(&role, &status); err != nil {
		s.t.Fatal(err)
	}
	return role, status
}

func TestRekeyOwnerSelf(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	na := s.replaceKeys(&a)
	if r := s.postRecord(a, v, rekeyRecord(v, 3, a.userID, "editor", na)); r.status != 400 {
		t.Fatalf("owner rekeyed as editor: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, rekeyRecord(v, 3, a.userID, "owner", na)); r.status != 204 {
		t.Fatalf("self rekey: %d %s", r.status, r.raw)
	}
	var owner string
	if err := s.store.DB.QueryRow(`SELECT owner_id FROM vaults WHERE id = ?`, v).Scan(&owner); err != nil || owner != a.userID {
		t.Fatalf("owner after self rekey: %q %v", owner, err)
	}
	if role, status := s.memberRow(v, a.userID); role != "owner" || status != "active" {
		t.Fatalf("owner row: %s %s", role, status)
	}
	// the owner keeps appending records and epochs
	s.mustMembership(a, v, 4, "role", b.userID, "reader")
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 2, map[string]any{"userId": a.userID, "sealed": b64(80)})); r.status != 204 {
		t.Fatalf("epoch after self rekey: %d %s", r.status, r.raw)
	}
}

func TestCommitNextBinding(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	s.addMember(a, v, 3, c, "reader")
	bb, bs := keysOf(b.userID)
	cb, cs := keysOf(c.userID)
	for name, next := range map[string]string{"empty": "", "any": b64(32)} {
		if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 4, c.userID, "reader", cb, cs, next))); r.status != 400 {
			t.Fatalf("no registered commitment, %s: %d %s", name, r.status, r.raw)
		}
	}
	nb := s.commitNextKey(b)
	for name, rec := range map[string]map[string]any{
		"other hash":   commitNextRecord(v, 4, b.userID, "editor", bb, bs, b64(32)),
		"other box":    commitNextRecord(v, 4, b.userID, "editor", b64(32), bs, nb),
		"other sign":   commitNextRecord(v, 4, b.userID, "editor", bb, b64(32), nb),
		"role changed": commitNextRecord(v, 4, b.userID, "reader", bb, bs, nb),
	} {
		if r := s.postRecord(a, v, withRequest(rec)); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	bad := commitNextRecord(v, 4, b.userID, "editor", bb, bs, nb)
	bad["request"] = map[string]any{"record": keyChangeRecord(v, b.userID, "commit-next", regKeys{next: b64(32)}), "signature": b64(64)}
	if r := s.postRecord(a, v, bad); r.status != 400 {
		t.Fatalf("embedded request names another hash: %d %s", r.status, r.raw)
	}
	good := withRequest(commitNextRecord(v, 4, b.userID, "editor", bb, bs, nb))
	if r := s.postRecord(a, v, good); r.status != 204 {
		t.Fatalf("commit-next: %d %s", r.status, r.raw)
	}
	if role, _ := s.memberRow(v, b.userID); role != "editor" {
		t.Fatalf("role: %s", role)
	}
	// the owner commits for itself, with its genesis keys
	na := s.commitNextKey(a)
	ab, as := s.latestKeys(a, v, a.userID)
	if r := s.postRecord(a, v, commitNextRecord(v, 5, a.userID, "owner", ab, as, na)); r.status != 204 {
		t.Fatalf("owner commit-next: %d %s", r.status, r.raw)
	}
}

// Review focus: records after a rekey name the member's new keys.
func TestRoleAfterRekey(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	nb := s.replaceKeys(&b)
	if r := s.postRecord(a, v, rekeyRecord(v, 3, b.userID, "editor", nb)); r.status != 204 {
		t.Fatalf("rekey: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(a, v, 4, "role", b.userID, "reader"); r.status != 400 {
		t.Fatalf("role naming the old keys: %d %s", r.status, r.raw)
	}
	role := memRecord(v, 4, "role", b.userID, "reader")
	role["boxPublic"], role["signPublic"], role["nextSignHash"] = nb.box, nb.sign, nb.next
	if r := s.postRecord(a, v, role); r.status != 204 {
		t.Fatalf("role naming the new keys: %d %s", r.status, r.raw)
	}
	back := memRecord(v, 5, "role", b.userID, "editor")
	back["boxPublic"], back["signPublic"] = nb.box, nb.sign
	if r := s.postRecord(a, v, back); r.status != 204 {
		t.Fatalf("role back: %d %s", r.status, r.raw)
	}
	tr := memRecord(v, 6, "transfer", b.userID, "owner")
	tr["boxPublic"], tr["signPublic"] = nb.box, nb.sign
	if r := s.postRecord(a, v, tr); r.status != 204 {
		t.Fatalf("transfer naming the new keys: %d %s", r.status, r.raw)
	}
}

// Review focus: remove and transfer after a rekey must name the member's
// new keys too, never the old ones a lost device holds.
func TestRemoveAndTransferAfterRekeyRefuseOldKeys(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	nb := s.replaceKeys(&b)
	if r := s.postRecord(a, v, rekeyRecord(v, 3, b.userID, "editor", nb)); r.status != 204 {
		t.Fatalf("rekey: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(a, v, 4, "transfer", b.userID, "owner"); r.status != 400 {
		t.Fatalf("transfer naming the old keys: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(a, v, 4, "remove", b.userID, "editor"); r.status != 400 {
		t.Fatalf("remove naming the old keys: %d %s", r.status, r.raw)
	}
	if role, status := s.memberRow(v, b.userID); role != "editor" || status != "active" {
		t.Fatalf("member after the refusals: %s %s", role, status)
	}
	rm := memRecord(v, 4, "remove", b.userID, "editor")
	rm["boxPublic"], rm["signPublic"] = nb.box, nb.sign
	if r := s.postRecord(a, v, rm); r.status != 204 {
		t.Fatalf("remove naming the new keys: %d %s", r.status, r.raw)
	}
}

// A member's commitment is set once, by create, add or commit-next, and
// replaced only by a rekey.
func TestCommitNextOnce(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c, nc := s.signupNext("c@example.com")
	d := s.signup("d@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	cid := s.mustInvite(a, v, "reader")
	if r := s.acceptInvite(c, cid); r.status != 204 {
		t.Fatalf("accept c: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, addWithNext(v, 3, c.userID, "reader", cid, nc)); r.status != 204 {
		t.Fatalf("add c: %d %s", r.status, r.raw)
	}
	s.addMember(a, v, 4, d, "reader")
	cb, cs := keysOf(c.userID)
	if r := s.postKeyChange(c, v, keyChangeBody(v, c.userID, "commit-next", regKeys{next: nc})); r.status != 400 {
		t.Fatalf("request after an add with a commitment: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 5, c.userID, "reader", cb, cs, nc))); r.status != 400 {
		t.Fatalf("commit-next after an add with a commitment: %d %s", r.status, r.raw)
	}

	nb := s.commitNextKey(b)
	bb, bs := keysOf(b.userID)
	s.mustMembership(a, v, 5, "role", b.userID, "reader")
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "commit-next", regKeys{next: nb})); r.status != 204 {
		t.Fatalf("first request: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 6, b.userID, "reader", bb, bs, nb))); r.status != 204 {
		t.Fatalf("first commit-next: %d %s", r.status, r.raw)
	}
	// a later role record without the field does not clear the commitment
	s.mustMembership(a, v, 7, "role", b.userID, "editor")
	if r := s.postKeyChange(b, v, keyChangeBody(v, b.userID, "commit-next", regKeys{next: nb})); r.status != 400 {
		t.Fatalf("second request: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 8, b.userID, "editor", bb, bs, nb))); r.status != 400 {
		t.Fatalf("second commit-next: %d %s", r.status, r.raw)
	}

	// a rekey sets a commitment too
	nd := s.replaceKeys(&d)
	if r := s.postRecord(a, v, rekeyRecord(v, 8, d.userID, "reader", nd)); r.status != 204 {
		t.Fatalf("rekey d: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 9, d.userID, "reader", nd.box, nd.sign, nd.next))); r.status != 400 {
		t.Fatalf("commit-next after a rekey: %d %s", r.status, r.raw)
	}
}

func TestCommitNextForMemberNeedsRequest(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	w := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	nb := s.commitNextKey(b)
	box, sign := keysOf(b.userID)
	record := func() map[string]any { return commitNextRecord(v, 3, b.userID, "editor", box, sign, nb) }
	if r := s.postRecord(a, v, record()); r.status != 400 || r.body["error"] != "bad_request" {
		t.Fatalf("no request: %d %s", r.status, r.raw)
	}
	req := func(m map[string]any) map[string]any {
		return m["request"].(map[string]any)["record"].(map[string]any)
	}
	for name, mut := range map[string]func(map[string]any){
		"kind":           func(m map[string]any) { req(m)["kind"] = "rekey" },
		"vault":          func(m map[string]any) { req(m)["vaultId"] = w },
		"user":           func(m map[string]any) { req(m)["userId"] = a.userID },
		"old sign key":   func(m map[string]any) { req(m)["oldSignPublic"] = b64(32) },
		"next sign hash": func(m map[string]any) { req(m)["nextSignHash"] = b64(32) },
		"signature":      func(m map[string]any) { m["request"].(map[string]any)["signature"] = b64(32) },
	} {
		rec := withRequest(record())
		mut(rec)
		if r := s.postRecord(a, v, rec); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := s.postRecord(a, v, withRequest(record())); r.status != 204 {
		t.Fatalf("matching request: %d %s", r.status, r.raw)
	}
}

func TestOwnCommitNextWithoutRequest(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	v := s.createVault(a)
	na := s.commitNextKey(a)
	box, sign := s.latestKeys(a, v, a.userID)
	bad := withRequest(commitNextRecord(v, 2, a.userID, "owner", box, sign, na))
	bad["request"].(map[string]any)["record"].(map[string]any)["oldSignPublic"] = b64(32)
	if r := s.postRecord(a, v, bad); r.status != 400 {
		t.Fatalf("own request naming another key: %d %s", r.status, r.raw)
	}
	if r := s.postRecord(a, v, commitNextRecord(v, 2, a.userID, "owner", box, sign, na)); r.status != 204 {
		t.Fatalf("own commit-next: %d %s", r.status, r.raw)
	}
}
