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
