package api

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// keysOf gives a user fixed, valid public keys, so that accept bodies and
// membership records agree.
func keysOf(userID string) (box, sign string) {
	b := sha256.Sum256([]byte("box-" + userID))
	g := sha256.Sum256([]byte("sign-" + userID))
	return base64.RawURLEncoding.EncodeToString(b[:]), base64.RawURLEncoding.EncodeToString(g[:])
}

// acceptSig is the acceptance signature acceptInvite sends for a user.
func acceptSig(userID string) string {
	h := sha512.Sum512([]byte("accept-" + userID))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// addWithNext is the add record for a user who accepted inviteID with the
// commitment next through acceptInvite, embedding that acceptance.
func addWithNext(vault string, version int, userID, role, inviteID, next string) map[string]any {
	rec := memRecord(vault, version, "add", userID, role)
	box, sign := keysOf(userID)
	rec["nextSignHash"] = next
	rec["acceptance"] = acceptance(vault, userID, inviteID, box, sign, next, acceptSig(userID))
	return rec
}

func inDays(d int) int64 { return time.Now().Add(time.Duration(d) * 24 * time.Hour).UnixMilli() }

func (s *testServer) createInvite(a account, vault, id, role string, expires int64) resp {
	s.t.Helper()
	return s.do("POST", "/vaults/"+vault+"/invites", a.token, map[string]any{"id": id, "role": role, "expiresAt": expires, "sealedKeys": b64(200)})
}

func (s *testServer) mustInvite(a account, vault, role string) string {
	s.t.Helper()
	id := b64(16)
	if r := s.createInvite(a, vault, id, role, inDays(7)); r.status != 204 {
		s.t.Fatalf("create invite: %d %s", r.status, r.raw)
	}
	return id
}

// acceptInvite accepts with the user's fixed keys and registered next-key
// commitment, with an acceptance signature when there is one.
func (s *testServer) acceptInvite(b account, id string) resp {
	s.t.Helper()
	box, sign := keysOf(b.userID)
	body := map[string]any{
		"boxPublic": box, "signPublic": sign, "mac": b64(32), "nextSignHash": s.registered(b).next,
		"envelopes": []map[string]any{{"epoch": 1, "sealed": b64(80)}}}
	if body["nextSignHash"] != "" {
		body["acceptanceSignature"] = acceptSig(b.userID)
	}
	return s.do("POST", "/invites/"+id+"/accept", b.token, body)
}

// addMember takes a user from invite to active member.
func (s *testServer) addMember(a account, vault string, version int, b account, role string) {
	s.t.Helper()
	id := s.mustInvite(a, vault, role)
	if r := s.acceptInvite(b, id); r.status != 204 {
		s.t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	s.mustMembership(a, vault, version, "add", b.userID, role)
}

func (s *testServer) inviteRows(vault string) int {
	var n int
	if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM invites WHERE vault_id = ?`, vault).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func TestInviteCreateGetAccept(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	id := s.mustInvite(a, v, "editor")
	g := s.do("GET", "/invites/"+id, b.token, nil)
	if g.status != 200 || g.body["vaultId"] != v || g.body["role"] != "editor" || g.body["sealedKeys"] == nil || g.body["expiresAt"] == nil {
		t.Fatalf("get: %d %s", g.status, g.raw)
	}
	if r := s.do("GET", "/invites/"+id, "", nil); r.status != 401 {
		t.Fatalf("no session: %d", r.status)
	}
	if r := s.acceptInvite(b, id); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	ms := s.do("GET", "/vaults/"+v+"/members", b.token, nil)
	if !strings.Contains(string(ms.raw), `"pending"`) {
		t.Fatalf("members: %s", ms.raw)
	}
	if k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil); k.status != 200 || len(k.body["envelopes"].([]any)) != 1 {
		t.Fatalf("pending keys: %d %s", k.status, k.raw)
	}
	if r := s.do("GET", "/vaults/"+v+"/changes?since=0", b.token, nil); r.status != 200 {
		t.Fatalf("pending changes: %d", r.status)
	}
	blob := s.blob(a, v)
	if r := s.do("GET", "/vaults/"+v+"/blobs/"+blob, b.token, nil); r.status != 200 {
		t.Fatalf("pending blob read: %d", r.status)
	}
	if r := s.do("PUT", "/vaults/"+v+"/blobs/"+b64(16), b.token, []byte("x")); r.status != 403 {
		t.Fatalf("pending blob write: %d", r.status)
	}
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["error"] != "forbidden" {
		t.Fatalf("pending commit: %v", res)
	}
	list := s.do("GET", "/vaults/"+v+"/invites", a.token, nil)
	var l []map[string]any
	jsonUnmarshal(list.raw, &l)
	if len(l) != 1 || l[0]["status"] != "accepted" || l[0]["role"] != "editor" {
		t.Fatalf("list: %s", list.raw)
	}
	acc := l[0]["accepted"].(map[string]any)
	box, sign := keysOf(b.userID)
	if acc["userId"] != b.userID || acc["email"] != "b@example.com" || acc["boxPublic"] != box || acc["signPublic"] != sign || acc["mac"] == nil {
		t.Fatalf("accepted: %v", acc)
	}
	if _, has := l[0]["sealedKeys"]; has {
		t.Fatal("list must not return sealedKeys")
	}
}

func TestInviteCreateValidation(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	v := s.createVault(a)
	id := s.mustInvite(a, v, "reader")
	if r := s.createInvite(a, v, id, "reader", inDays(1)); r.status != 409 || r.body["error"] != "exists" {
		t.Fatalf("dup: %d %s", r.status, r.raw)
	}
	for name, c := range map[string]struct {
		id, role string
		exp      int64
	}{
		"bad id":    {"short", "editor", inDays(1)},
		"owner":     {b64(16), "owner", inDays(1)},
		"junk":      {b64(16), "admin", inDays(1)},
		"past":      {b64(16), "editor", time.Now().Add(-time.Minute).UnixMilli()},
		"too far":   {b64(16), "editor", inDays(31)},
		"no expiry": {b64(16), "editor", 0},
	} {
		if r := s.createInvite(a, v, c.id, c.role, c.exp); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := s.createInvite(a, v, b64(16), "editor", inDays(30)); r.status != 204 {
		t.Fatalf("30 days: %d %s", r.status, r.raw)
	}
	body := func(sealed string) map[string]any {
		return map[string]any{"id": b64(16), "role": "editor", "expiresAt": inDays(1), "sealedKeys": sealed}
	}
	for name, sealed := range map[string]string{"empty": "", "not b64": "!!!", "huge": strings.Repeat("A", 64*1024+4)} {
		if r := s.do("POST", "/vaults/"+v+"/invites", a.token, body(sealed)); r.status != 400 {
			t.Fatalf("sealedKeys %s: %d", name, r.status)
		}
	}
}

func TestInviteSingleUseAndExpiry(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	id := s.mustInvite(a, v, "editor")
	if r := s.acceptInvite(b, id); r.status != 204 {
		t.Fatalf("accept: %d", r.status)
	}
	if r := s.acceptInvite(c, id); r.status != 409 || r.body["error"] != "used" {
		t.Fatalf("second accept: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/invites/"+id, c.token, nil); r.status != 409 || r.body["error"] != "used" {
		t.Fatalf("get used: %d %s", r.status, r.raw)
	}
	// used wins over already_member
	if r := s.acceptInvite(b, id); r.status != 409 || r.body["error"] != "used" {
		t.Fatalf("same user twice: %d %s", r.status, r.raw)
	}
	old := s.mustInvite(a, v, "reader")
	if _, err := s.store.DB.Exec(`UPDATE invites SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Second).UnixMilli(), old); err != nil {
		t.Fatal(err)
	}
	if r := s.do("GET", "/invites/"+old, c.token, nil); r.status != 410 || r.body["error"] != "expired" {
		t.Fatalf("get expired: %d %s", r.status, r.raw)
	}
	if r := s.acceptInvite(c, old); r.status != 410 || r.body["error"] != "expired" {
		t.Fatalf("accept expired: %d %s", r.status, r.raw)
	}
	// expired wins over used
	if _, err := s.store.DB.Exec(`UPDATE invites SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Second).UnixMilli(), id); err != nil {
		t.Fatal(err)
	}
	if r := s.acceptInvite(c, id); r.status != 410 {
		t.Fatalf("expired and used: %d", r.status)
	}
	if r := s.acceptInvite(c, b64(16)); r.status != 404 || r.body["error"] != "not_found" {
		t.Fatalf("unknown: %d", r.status)
	}
	if r := s.do("GET", "/invites/"+b64(16), c.token, nil); r.status != 404 {
		t.Fatalf("get unknown: %d", r.status)
	}
	if k := s.do("GET", "/vaults/"+v+"/keys", c.token, nil); k.status != 404 {
		t.Fatalf("failed accept must not add c: %d", k.status)
	}
}

func TestInviteAcceptValidation(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	id := s.mustInvite(a, v, "editor")
	box, sign := keysOf(b.userID)
	good := func() map[string]any {
		return map[string]any{"boxPublic": box, "signPublic": sign, "mac": b64(32), "envelopes": []map[string]any{{"epoch": 1, "sealed": b64(80)}}}
	}
	for name, mut := range map[string]func(map[string]any){
		"short box":    func(m map[string]any) { m["boxPublic"] = b64(8) },
		"short sign":   func(m map[string]any) { m["signPublic"] = b64(8) },
		"short mac":    func(m map[string]any) { m["mac"] = b64(16) },
		"no envelopes": func(m map[string]any) { m["envelopes"] = []map[string]any{} },
		"bad epoch":    func(m map[string]any) { m["envelopes"] = []map[string]any{{"epoch": 7, "sealed": b64(80)}} },
		"dup epoch": func(m map[string]any) {
			m["envelopes"] = []map[string]any{{"epoch": 1, "sealed": b64(80)}, {"epoch": 1, "sealed": b64(80)}}
		},
		"bad sealed": func(m map[string]any) { m["envelopes"] = []map[string]any{{"epoch": 1, "sealed": "!"}} },
	} {
		m := good()
		mut(m)
		if r := s.do("POST", "/invites/"+id+"/accept", b.token, m); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := s.do("POST", "/invites/"+id+"/accept", b.token, good()); r.status != 204 {
		t.Fatalf("good after failures: %d %s", r.status, r.raw)
	}
}

func TestOnlyOwnerManagesInvites(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	id := s.mustInvite(a, v, "reader")
	if r := s.createInvite(b, v, b64(16), "reader", inDays(1)); r.status != 403 {
		t.Fatalf("editor create: %d", r.status)
	}
	if r := s.createInvite(c, v, b64(16), "reader", inDays(1)); r.status != 404 {
		t.Fatalf("stranger create: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/invites", b.token, nil); r.status != 403 {
		t.Fatalf("editor list: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/invites", c.token, nil); r.status != 404 {
		t.Fatalf("stranger list: %d", r.status)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/invites/"+id, b.token, nil); r.status != 403 {
		t.Fatalf("editor delete: %d", r.status)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/invites/"+id, c.token, nil); r.status != 404 {
		t.Fatalf("stranger delete: %d", r.status)
	}
	if r := s.do("GET", "/invites/"+id, c.token, nil); r.status != 200 {
		t.Fatalf("invite survived: %d", r.status)
	}
	if r := s.do("DELETE", "/vaults/"+v+"/invites/"+b64(16), a.token, nil); r.status != 404 {
		t.Fatalf("delete unknown: %d", r.status)
	}
	// an invite id from another vault is unknown here
	w := s.createVault(a)
	if r := s.do("DELETE", "/vaults/"+w+"/invites/"+id, a.token, nil); r.status != 404 {
		t.Fatalf("delete via other vault: %d", r.status)
	}
}

func TestListInvitesShowsOpenAndAccepted(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	open := s.mustInvite(a, v, "reader")
	acc := s.mustInvite(a, v, "editor")
	s.acceptInvite(b, acc)
	var l []map[string]any
	jsonUnmarshal(s.do("GET", "/vaults/"+v+"/invites", a.token, nil).raw, &l)
	st := map[string]string{}
	for _, i := range l {
		st[i["id"].(string)] = i["status"].(string)
		if i["id"] == open && i["accepted"] != nil {
			t.Fatal("open invite has accepted")
		}
	}
	if len(l) != 2 || st[open] != "open" || st[acc] != "accepted" {
		t.Fatalf("list: %v", l)
	}
}

func TestActivationDeletesInvite(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	id := s.mustInvite(a, v, "editor")
	s.acceptInvite(b, id)
	s.mustMembership(a, v, 2, "add", b.userID, "editor")
	if s.inviteRows(v) != 0 {
		t.Fatal("invite row should be deleted on activation")
	}
	if r := s.do("GET", "/invites/"+id, b.token, nil); r.status != 404 {
		t.Fatalf("get after activation: %d", r.status)
	}
	var l []map[string]any
	jsonUnmarshal(s.do("GET", "/vaults/"+v+"/invites", a.token, nil).raw, &l)
	if len(l) != 0 {
		t.Fatalf("list after activation: %v", l)
	}
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["ok"] != true {
		t.Fatalf("activated commit: %v", res)
	}
	// the envelopes the invitee sealed stay
	if k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil); len(k.body["envelopes"].([]any)) != 1 {
		t.Fatalf("envelopes: %s", k.raw)
	}
}

func TestAddNeedsPendingRowWithMatchingKeysAndRole(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	if r := s.appendMembership(a, v, 2, "add", b.userID, "editor"); r.status != 404 || r.body["error"] != "not_found" {
		t.Fatalf("no invite: %d %s", r.status, r.raw)
	}
	open := s.mustInvite(a, v, "editor")
	_ = open
	if r := s.appendMembership(a, v, 2, "add", b.userID, "editor"); r.status != 404 {
		t.Fatalf("open invite only: %d", r.status)
	}
	id := s.mustInvite(a, v, "editor")
	s.acceptInvite(b, id)
	rec := memRecord(v, 2, "add", b.userID, "editor")
	rec["boxPublic"] = b64(32)
	if r := s.do("POST", "/vaults/"+v+"/membership", a.token, map[string]any{"version": 2, "record": rec, "signature": b64(64)}); r.status != 400 {
		t.Fatalf("wrong box key: %d", r.status)
	}
	rec = memRecord(v, 2, "add", b.userID, "editor")
	rec["signPublic"] = b64(32)
	if r := s.do("POST", "/vaults/"+v+"/membership", a.token, map[string]any{"version": 2, "record": rec, "signature": b64(64)}); r.status != 400 {
		t.Fatalf("wrong sign key: %d", r.status)
	}
	if r := s.appendMembership(a, v, 2, "add", b.userID, "reader"); r.status != 400 {
		t.Fatalf("role differs from invite: %d", r.status)
	}
	if s.inviteRows(v) != 2 {
		t.Fatal("failed adds must keep the invites")
	}
	s.mustMembership(a, v, 2, "add", b.userID, "editor")
	if r := s.appendMembership(a, v, 3, "add", b.userID, "editor"); r.status != 409 || r.body["error"] != "already_member" {
		t.Fatalf("active: %d %s", r.status, r.raw)
	}
	_ = c
}

func TestDeleteInviteRemovesPendingMember(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	open := s.mustInvite(a, v, "reader")
	if r := s.do("DELETE", "/vaults/"+v+"/invites/"+open, a.token, nil); r.status != 204 {
		t.Fatalf("delete open: %d", r.status)
	}
	if r := s.do("GET", "/invites/"+open, b.token, nil); r.status != 404 {
		t.Fatalf("get deleted: %d", r.status)
	}
	if r := s.acceptInvite(b, open); r.status != 404 {
		t.Fatalf("accept deleted: %d", r.status)
	}
	id := s.mustInvite(a, v, "editor")
	s.acceptInvite(b, id)
	if r := s.do("DELETE", "/vaults/"+v+"/invites/"+id, a.token, nil); r.status != 204 {
		t.Fatalf("delete accepted: %d", r.status)
	}
	if k := s.do("GET", "/vaults/"+v+"/keys", b.token, nil); k.status != 404 {
		t.Fatalf("pending member should be gone: %d %s", k.status, k.raw)
	}
	var n int
	if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM envelopes WHERE vault_id = ? AND user_id = ?`, v, b.userID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("envelopes left: %d %v", n, err)
	}
	if r := s.appendMembership(a, v, 2, "add", b.userID, "editor"); r.status != 404 {
		t.Fatalf("add after delete: %d", r.status)
	}
	if r := s.do("GET", "/invites/"+id, b.token, nil); r.status != 404 {
		t.Fatalf("get after delete: %d", r.status)
	}
	// the user can be invited again
	again := s.mustInvite(a, v, "reader")
	if r := s.acceptInvite(b, again); r.status != 204 {
		t.Fatalf("re-accept: %d %s", r.status, r.raw)
	}
}

func TestAcceptByExistingMember(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	id := s.mustInvite(a, v, "reader")
	if r := s.acceptInvite(b, id); r.status != 409 || r.body["error"] != "already_member" {
		t.Fatalf("active member: %d %s", r.status, r.raw)
	}
	if r := s.acceptInvite(a, id); r.status != 409 || r.body["error"] != "already_member" {
		t.Fatalf("owner: %d %s", r.status, r.raw)
	}
	// a pending member cannot accept a second invite either
	c := s.signup("c@example.com")
	i1, i2 := s.mustInvite(a, v, "reader"), s.mustInvite(a, v, "reader")
	s.acceptInvite(c, i1)
	if r := s.acceptInvite(c, i2); r.status != 409 || r.body["error"] != "already_member" {
		t.Fatalf("pending: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/invites/"+i2, c.token, nil); r.status != 200 {
		t.Fatalf("invite stays open: %d", r.status)
	}
}

func TestRemovedMemberCannotCommit(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["ok"] != true {
		t.Fatalf("commit before: %v", res)
	}
	s.mustMembership(a, v, 3, "role", b.userID, "reader")
	if res := s.commit(b, v, change(b64(16), 0, nil)); res[0]["error"] != "forbidden" {
		t.Fatalf("demoted commit: %v", res)
	}
	s.mustMembership(a, v, 4, "remove", b.userID, "reader")
	r := s.do("POST", "/vaults/"+v+"/commit", b.token, map[string]any{"changes": []map[string]any{change(b64(16), 0, nil)}})
	if r.status != 404 {
		t.Fatalf("removed commit: %d %s", r.status, r.raw)
	}
	var n int
	s.store.DB.QueryRow(`SELECT COUNT(*) FROM changes WHERE vault_id = ? AND user_id = ?`, v, b.userID).Scan(&n)
	if n != 1 {
		t.Fatalf("changes by b: %d", n)
	}
}

// The owner's devices activate a new member on this notice instead of waiting
// for their next poll. It carries the unchanged headSeq.
func TestAcceptPublishesNotice(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	s.commit(a, v, change(b64(16), 0, nil))
	id := s.mustInvite(a, v, "editor")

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

	if r := s.acceptInvite(b, id); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	readCtx, cancel2 := context.WithTimeout(ctx, time.Second)
	defer cancel2()
	var msg map[string]any
	if err := wsjson.Read(readCtx, c, &msg); err != nil {
		t.Fatal(err)
	}
	if msg["vaultId"] != v || msg["seq"] != float64(1) || msg["event"] != "invite-accepted" {
		t.Fatalf("got %v", msg)
	}
}

// acceptance is the invitee's signed acceptance as an add record embeds it.
func acceptance(vault, userID, inviteID, box, sign, next, sig string) map[string]any {
	return map[string]any{
		"record": map[string]any{
			"vaultId": vault, "userId": userID, "inviteId": inviteID, "boxPublic": box, "signPublic": sign, "nextSignHash": next,
		},
		"signature": sig,
	}
}

func TestAddBindsAcceptedNext(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b, nb := s.signupNext("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	box, sign := keysOf(b.userID)
	sig := b64(64)
	accept := func(u account, id, next string) resp {
		return s.do("POST", "/invites/"+id+"/accept", u.token, map[string]any{
			"boxPublic": box, "signPublic": sign, "mac": b64(32), "nextSignHash": next, "acceptanceSignature": sig,
			"envelopes": []map[string]any{{"epoch": 1, "sealed": b64(80)}}})
	}
	id := s.mustInvite(a, v, "editor")
	for name, next := range map[string]string{"none": "", "other": b64(32)} {
		if r := accept(b, id, next); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("accept with %s commitment: %d %s", name, r.status, r.raw)
		}
	}
	if r := accept(c, id, b64(32)); r.status != 400 {
		t.Fatalf("a commitment from an account without one: %d %s", r.status, r.raw)
	}
	if r := accept(b, id, nb); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	var l []map[string]any
	jsonUnmarshal(s.do("GET", "/vaults/"+v+"/invites", a.token, nil).raw, &l)
	if acc := l[0]["accepted"].(map[string]any); acc["nextSignHash"] != nb || acc["acceptanceSignature"] != sig {
		t.Fatalf("listed: %v", acc)
	}
	add := func(next any) resp {
		rec := memRecord(v, 2, "add", b.userID, "editor")
		if next != nil {
			rec["nextSignHash"] = next
			rec["acceptance"] = acceptance(v, b.userID, id, box, sign, next.(string), sig)
		}
		return s.postRecord(a, v, rec)
	}
	if r := add(nil); r.status != 400 {
		t.Fatalf("add without commitment: %d %s", r.status, r.raw)
	}
	if r := add(b64(32)); r.status != 400 {
		t.Fatalf("add with another commitment: %d %s", r.status, r.raw)
	}
	if r := add(nb); r.status != 204 {
		t.Fatalf("add: %d %s", r.status, r.raw)
	}
}

// An invitee with a next key signs its acceptance; the add that commits the
// key must embed that acceptance unchanged, so that no owner can plant a
// commitment of its own.
func TestAddNeedsTheSignedAcceptance(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b, nb := s.signupNext("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	box, sign := keysOf(b.userID)
	sig := b64(64)
	body := func(next string) map[string]any {
		return map[string]any{"boxPublic": box, "signPublic": sign, "mac": b64(32), "nextSignHash": next,
			"envelopes": []map[string]any{{"epoch": 1, "sealed": b64(80)}}}
	}
	id := s.mustInvite(a, v, "editor")
	for name, value := range map[string]any{"missing": nil, "short": b64(32), "not b64u": "!"} {
		m := body(nb)
		if value != nil {
			m["acceptanceSignature"] = value
		}
		if r := s.do("POST", "/invites/"+id+"/accept", b.token, m); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("accept with a %s acceptance signature: %d %s", name, r.status, r.raw)
		}
	}
	m := body(nb)
	m["acceptanceSignature"] = sig
	if r := s.do("POST", "/invites/"+id+"/accept", b.token, m); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}

	good := func() map[string]any { return acceptance(v, b.userID, id, box, sign, nb, sig) }
	for name, mut := range map[string]func(map[string]any){
		"no acceptance":   func(acc map[string]any) { delete(acc, "record"); delete(acc, "signature") },
		"other vault":     func(acc map[string]any) { acc["record"].(map[string]any)["vaultId"] = b64(16) },
		"other user":      func(acc map[string]any) { acc["record"].(map[string]any)["userId"] = c.userID },
		"other invite":    func(acc map[string]any) { acc["record"].(map[string]any)["inviteId"] = b64(16) },
		"other box":       func(acc map[string]any) { acc["record"].(map[string]any)["boxPublic"] = b64(32) },
		"other sign":      func(acc map[string]any) { acc["record"].(map[string]any)["signPublic"] = b64(32) },
		"other next":      func(acc map[string]any) { acc["record"].(map[string]any)["nextSignHash"] = b64(32) },
		"other signature": func(acc map[string]any) { acc["signature"] = b64(64) },
	} {
		rec := memRecord(v, 2, "add", b.userID, "editor")
		rec["nextSignHash"] = nb
		acc := good()
		mut(acc)
		if len(acc) > 0 {
			rec["acceptance"] = acc
		}
		if r := s.postRecord(a, v, rec); r.status != 400 || r.body["error"] != "bad_request" {
			t.Fatalf("add with %s: %d %s", name, r.status, r.raw)
		}
	}
	rec := memRecord(v, 2, "add", b.userID, "editor")
	rec["nextSignHash"] = nb
	rec["acceptance"] = good()
	if r := s.postRecord(a, v, rec); r.status != 204 {
		t.Fatalf("add with the acceptance: %d %s", r.status, r.raw)
	}

	// Without a commitment there is nothing to sign, and nothing to embed.
	cbox, csign := keysOf(c.userID)
	cid := s.mustInvite(a, v, "reader")
	m = body("")
	m["boxPublic"], m["signPublic"], m["acceptanceSignature"] = cbox, csign, sig
	if r := s.do("POST", "/invites/"+cid+"/accept", c.token, m); r.status != 400 {
		t.Fatalf("an acceptance signature without a commitment: %d %s", r.status, r.raw)
	}
	if r := s.acceptInvite(c, cid); r.status != 204 {
		t.Fatalf("accept without a commitment: %d %s", r.status, r.raw)
	}
	rec = memRecord(v, 3, "add", c.userID, "reader")
	rec["acceptance"] = acceptance(v, c.userID, cid, cbox, csign, "", sig)
	if r := s.postRecord(a, v, rec); r.status != 400 {
		t.Fatalf("an acceptance without a commitment: %d %s", r.status, r.raw)
	}
	s.mustMembership(a, v, 3, "add", c.userID, "reader")
}

// The add binds the commitment the invitee sent on accept. One registered
// later is committed afterwards with a commit-next.
func TestAddAfterInviteeRegistersNextKey(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(a)
	if r := s.acceptInvite(c, s.mustInvite(a, v, "reader")); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	nc := s.commitNextKey(c)
	rec := memRecord(v, 2, "add", c.userID, "reader")
	rec["nextSignHash"] = nc
	if r := s.postRecord(a, v, rec); r.status != 400 {
		t.Fatalf("add with a commitment not sent on accept: %d %s", r.status, r.raw)
	}
	rec["nextSignHash"] = ""
	if r := s.postRecord(a, v, rec); r.status != 204 {
		t.Fatalf("add with the accepted commitment: %d %s", r.status, r.raw)
	}
	box, sign := keysOf(c.userID)
	if r := s.postRecord(a, v, withRequest(commitNextRecord(v, 3, c.userID, "reader", box, sign, nc))); r.status != 204 {
		t.Fatalf("commit-next after the add: %d %s", r.status, r.raw)
	}
}
