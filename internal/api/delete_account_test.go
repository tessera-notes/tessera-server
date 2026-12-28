package api

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
)

func (s *testServer) deleteAccount(adm account, id, email string) resp {
	s.t.Helper()
	return s.do("DELETE", "/admin/users/"+id, adm.token, map[string]any{"confirmEmail": email})
}

// accountTables says, per table, which columns to compare and which rows
// belong to the deleted account u or its owned vault v. Times a request
// writes on its own (last seen) are left out of the comparison.
var accountTables = []struct{ table, columns, mine string }{
	{"users", "id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, is_admin, created, next_sign_hash, enc_next_key, enc_next_key_recovery, enc_previous_keys, enc_previous_keys_recovery, disabled, quota_mb, owned_bytes, recovery_confirmed_at", "id = :u"},
	{"devices", "id, user_id, name, platform, created", "user_id = :u"},
	{"sessions", "token_hash, user_id, device_id, created", "user_id = :u"},
	{"keyrings", "*", "user_id = :u"},
	{"reset_tokens", "*", "user_id = :u"},
	{"vaults", "*", "id = :v"},
	{"members", "*", "vault_id = :v OR user_id = :u"},
	{"membership", "*", "vault_id = :v"},
	{"epochs", "*", "vault_id = :v"},
	{"envelopes", "*", "vault_id = :v OR user_id = :u"},
	{"grants", "*", "vault_id = :v OR user_id = :u"},
	{"key_changes", "*", "vault_id = :v OR user_id = :u"},
	{"invites", "*", "vault_id = :v OR accepted_user = :u"},
	{"files", "*", "vault_id = :v"},
	{"changes", "*", "vault_id = :v"},
	{"blobs", "*", "vault_id = :v"},
	{"restore_heads", "*", "vault_id = :v"},
	{"restores", "*", "0"},
	{"settings", "*", "0"},
	// A code the account used stays spent, by a deleted account.
	{"signup_codes", "id, code_hash, note, created, expires_at, IIF(used_by = :u, 'deleted', used_by)", "0"},
}

// rows reads a table's rows matching where, as text, in a stable order.
func (s *testServer) rows(table, columns, where, u, v string) []string {
	s.t.Helper()
	rs, err := s.store.DB.Query(`SELECT `+columns+` FROM `+table+` WHERE `+where, sql.Named("u", u), sql.Named("v", v))
	if err != nil {
		s.t.Fatalf("%s: %v", table, err)
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	var out []string
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			s.t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%#v", vals))
	}
	if err := rs.Err(); err != nil {
		s.t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// othersData is every row that is not the account's or its vault's.
func (s *testServer) othersData(u, v string) map[string][]string {
	out := map[string][]string{}
	for _, x := range accountTables {
		out[x.table] = s.rows(x.table, x.columns, `NOT (`+x.mine+`)`, u, v)
	}
	return out
}

func (s *testServer) fileNames(vault string) []string {
	s.t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "blobs", vault))
	if err != nil && !os.IsNotExist(err) {
		s.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestDeleteAccountExactly(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")

	// b owns a vault shared with c, with blobs from both.
	vb := s.createVault(b)
	s.addMember(b, vb, 2, c, "editor")
	s.commit(b, vb, change(b64(16), 0, s.blob(b, vb)))
	s.commit(c, vb, change(b64(16), 0, s.blob(c, vb)))
	// c owns a vault b edits, where b has a grant and a key-change request.
	vc := s.createVault(c)
	s.addMember(c, vc, 2, b, "editor")
	s.putGrant(c, vc, b.userID, 1)
	s.commit(b, vc, change(b64(16), 0, s.blob(b, vc)))
	s.commit(c, vc, change(b64(16), 0, s.blob(c, vc)))
	// a owns a vault b joined but was never added to.
	va := s.createVault(a)
	s.addMember(a, va, 2, c, "reader")
	if r := s.acceptInvite(b, s.mustInvite(a, va, "editor")); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	if r := s.login(b, "Phone"); r.status != 200 {
		t.Fatalf("second device: %d %s", r.status, r.raw)
	}
	if r := s.do("PUT", "/me/keyring", b.token, map[string]any{"baseVersion": 0, "data": b64(64)}); r.status != 200 {
		t.Fatalf("keyring: %d %s", r.status, r.raw)
	}
	if r := s.do("PUT", "/me/keyring", c.token, map[string]any{"baseVersion": 0, "data": b64(64)}); r.status != 200 {
		t.Fatalf("keyring: %d %s", r.status, r.raw)
	}
	s.recordRestore("gen-1", map[string]int64{vb: 1, vc: 1, va: 1})
	now := time.Now().UnixMilli()
	for _, q := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?), (?, ?, ?)`, []any{b64(32), b.userID, now + 1e6, b64(32), c.userID, now + 1e6}},
		{`INSERT INTO key_changes (vault_id, user_id, kind, record, signature, created) VALUES (?, ?, 'rekey', '{}', ?, ?)`, []any{vc, b.userID, b64(64), now}},
		{`INSERT INTO signup_codes (id, code_hash, note, created, expires_at, used_by) VALUES (?, ?, '', ?, ?, ?), (?, ?, '', ?, ?, ?)`, []any{b64(16), b64(32), now, now + 1e6, b.userID, b64(16), b64(32), now, now + 1e6, c.userID}},
	} {
		if _, err := s.store.DB.Exec(q.q, q.args...); err != nil {
			t.Fatal(err)
		}
	}

	// The preview names what goes.
	p := s.do("GET", "/admin/users/"+b.userID+"/delete-preview", a.token, nil)
	if p.status != 200 {
		t.Fatalf("preview: %d %s", p.status, p.raw)
	}
	owned := p.body["ownedVaults"].([]any)
	if len(owned) != 1 || owned[0].(map[string]any)["id"] != vb || owned[0].(map[string]any)["encName"] == "" ||
		owned[0].(map[string]any)["members"] != float64(1) || p.body["memberships"] != float64(2) || p.body["devices"] != float64(2) {
		t.Fatalf("preview: %s", p.raw)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bws := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, bws, map[string]any{"auth": b.token}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, bws, c, vc)

	before := s.othersData(b.userID, vb)
	if len(before["blobs"]) != 2 || len(before["changes"]) == 0 || len(before["members"]) != 3 {
		t.Fatalf("others' data before: %v", before)
	}
	vcFiles, vaFiles := s.fileNames(vc), s.fileNames(va)
	if len(s.fileNames(vb)) != 2 || len(vcFiles) != 2 {
		t.Fatalf("files before: %v %v", s.fileNames(vb), vcFiles)
	}

	if r := s.deleteAccount(a, b.userID, " B@example.com"); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}

	// Nothing of anyone else changed, and nothing of the account is left.
	after := s.othersData(b.userID, vb)
	for _, x := range accountTables {
		if !slices.Equal(before[x.table], after[x.table]) {
			t.Errorf("%s changed:\nbefore %v\nafter  %v", x.table, before[x.table], after[x.table])
		}
		if left := s.rows(x.table, "*", x.mine, b.userID, vb); x.mine != "0" && len(left) > 0 {
			t.Errorf("%s left: %v", x.table, left)
		}
	}
	if left := s.rows("signup_codes", "*", "used_by = :u", b.userID, vb); len(left) > 0 {
		t.Errorf("sign-up code still linked: %v", left)
	}
	if got := s.fileNames(vb); len(got) != 0 {
		t.Errorf("deleted vault's files left: %v", got)
	}
	if got := s.fileNames(vc); !slices.Equal(got, vcFiles) {
		t.Errorf("other vault's files: %v, want %v", got, vcFiles)
	}
	if got := s.fileNames(va); !slices.Equal(got, vaFiles) {
		t.Errorf("other vault's files: %v, want %v", got, vaFiles)
	}

	// The socket closes, the sessions are refused and c's vault goes on.
	var err error
	for err == nil {
		_, _, err = bws.Read(ctx)
	}
	if websocket.CloseStatus(err) != 4001 {
		t.Fatalf("deleted user's socket: %v", err)
	}
	if me := s.do("GET", "/me", b.token, nil); me.status != 401 {
		t.Fatalf("old session: %d %s", me.status, me.raw)
	}
	if r := s.do("GET", "/vaults/"+vb+"/changes?since=0", c.token, nil); r.status != 404 {
		t.Fatalf("deleted vault: %d %s", r.status, r.raw)
	}
	s.commit(c, vc, change(b64(16), 0, s.blob(c, vc)))
	if r := s.do("GET", "/admin/users/"+b.userID+"/delete-preview", a.token, nil); r.status != 404 {
		t.Fatalf("preview of a deleted account: %d %s", r.status, r.raw)
	}
	if r := s.deleteAccount(a, b.userID, b.email); r.status != 404 {
		t.Fatalf("delete again: %d %s", r.status, r.raw)
	}

	// The email is free.
	again := s.signup("b@example.com")
	if again.userID == b.userID {
		t.Fatal("the new account reuses the old id")
	}
	if r := s.do("GET", "/vaults", again.token, nil); r.status != 200 || strings.TrimSpace(string(r.raw)) != "[]" {
		t.Fatalf("new account's vaults: %d %s", r.status, r.raw)
	}
}

func TestDeleteAccountRefusals(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(c)

	for _, r := range []resp{
		s.deleteAccount(b, c.userID, c.email),
		s.do("GET", "/admin/users/"+c.userID+"/delete-preview", b.token, nil),
	} {
		if r.status != 403 {
			t.Fatalf("not an admin: %d %s", r.status, r.raw)
		}
	}
	if r := s.deleteAccount(a, a.userID, a.email); r.status != 409 || r.body["error"] != "self" {
		t.Fatalf("self: %d %s", r.status, r.raw)
	}
	for _, email := range []string{"", "b@example.com", "c@example.co"} {
		if r := s.deleteAccount(a, c.userID, email); r.status != 400 {
			t.Fatalf("confirmation %q: %d %s", email, r.status, r.raw)
		}
	}
	if r := s.do("DELETE", "/admin/users/"+c.userID, a.token, nil); r.status != 400 {
		t.Fatalf("no body: %d %s", r.status, r.raw)
	}
	if r := s.deleteAccount(a, b64(16), "x@example.com"); r.status != 404 {
		t.Fatalf("unknown: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/admin/users/"+b64(16)+"/delete-preview", a.token, nil); r.status != 404 {
		t.Fatalf("unknown preview: %d %s", r.status, r.raw)
	}
	// Nothing went.
	if r := s.do("GET", "/vaults/"+v+"/changes?since=0", c.token, nil); r.status != 200 {
		t.Fatalf("refused deletion touched the account: %d %s", r.status, r.raw)
	}

	// Another admin may be deleted while one is left.
	if r := s.patchUser(a, b.userID, map[string]any{"admin": true}); r.status != 200 {
		t.Fatalf("make admin: %d %s", r.status, r.raw)
	}
	if r := s.deleteAccount(b, a.userID, a.email); r.status != 204 {
		t.Fatalf("delete the other admin: %d %s", r.status, r.raw)
	}
	if r := s.deleteAccount(b, b.userID, b.email); r.status != 409 {
		t.Fatalf("the last admin, self: %d %s", r.status, r.raw)
	}
}

// A member whose account was deleted stays in the chain: the members list
// marks them, and the owner can still rotate the key and remove them.
func TestMembersMarksDeleted(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	d := s.signup("d@example.com")
	v := s.createVault(c)
	s.addMember(c, v, 2, b, "editor")
	s.addMember(c, v, 3, d, "reader")
	s.commit(b, v, change(b64(16), 0, s.blob(b, v)))
	chain := s.do("GET", "/vaults/"+v+"/keys", d.token, nil).body["membership"].([]any)

	if r := s.deleteAccount(a, b.userID, b.email); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	members := func(who account) map[string]map[string]any {
		t.Helper()
		r := s.do("GET", "/vaults/"+v+"/members", who.token, nil)
		var ms []map[string]any
		if r.status != 200 || jsonUnmarshal(r.raw, &ms) != nil {
			t.Fatalf("members: %d %s", r.status, r.raw)
		}
		out := map[string]map[string]any{}
		for _, m := range ms {
			out[m["userId"].(string)] = m
		}
		return out
	}
	for _, who := range []account{c, d} {
		ms := members(who)
		if len(ms) != 3 {
			t.Fatalf("members: %v", ms)
		}
		if m := ms[b.userID]; m["deleted"] != true || m["role"] != "editor" || m["status"] != "active" || m["email"] != "" {
			t.Fatalf("deleted member: %v", m)
		}
		for _, id := range []string{c.userID, d.userID} {
			if m := ms[id]; m["deleted"] == true || m["email"] == "" {
				t.Fatalf("member: %v", m)
			}
		}
	}
	// The chain and b's changes are as they were.
	k := s.do("GET", "/vaults/"+v+"/keys", d.token, nil)
	if got := k.body["membership"].([]any); fmt.Sprint(got) != fmt.Sprint(chain) {
		t.Fatalf("chain changed:\n%v\n%v", got, chain)
	}
	if r := s.do("GET", "/vaults/"+v+"/changes?since=0", d.token, nil); len(r.body["changes"].([]any)) != 1 {
		t.Fatalf("changes: %s", r.raw)
	}

	// A rotation sealed to the chain's members, b included, goes through;
	// b's envelope has no account to go to.
	env := func(u string) map[string]any { return map[string]any{"userId": u, "sealed": b64(80)} }
	if r := s.do("POST", "/vaults/"+v+"/epochs", c.token, epochBody(v, 2, env(c.userID), env(b.userID), env(d.userID))); r.status != 204 {
		t.Fatalf("rotate with the deleted member: %d %s", r.status, r.raw)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", c.token, epochBody(v, 3, env(c.userID), env(b64(16)))); r.status != 400 {
		t.Fatalf("envelope for a stranger: %d %s", r.status, r.raw)
	}
	// Only the owner removes them, with the keys the chain holds.
	if r := s.appendMembership(d, v, 4, "remove", b.userID, "editor"); r.status != 403 {
		t.Fatalf("remove by a reader: %d %s", r.status, r.raw)
	}
	bad := memRecord(v, 4, "remove", b.userID, "editor")
	bad["signPublic"] = b64(32)
	if r := s.do("POST", "/vaults/"+v+"/membership", c.token, map[string]any{"version": 4, "record": bad, "signature": b64(64)}); r.status != 400 {
		t.Fatalf("remove with other keys: %d %s", r.status, r.raw)
	}
	if r := s.appendMembership(c, v, 4, "remove", b64(16), "editor"); r.status != 400 {
		t.Fatalf("remove a stranger: %d %s", r.status, r.raw)
	}
	s.mustMembership(c, v, 4, "remove", b.userID, "editor")
	if ms := members(c); len(ms) != 2 || ms[b.userID] != nil {
		t.Fatalf("after remove: %v", ms)
	}
	if r := s.appendMembership(c, v, 5, "remove", b.userID, "editor"); r.status != 400 {
		t.Fatalf("remove twice: %d %s", r.status, r.raw)
	}
	if r := s.do("POST", "/vaults/"+v+"/epochs", c.token, epochBody(v, 3, env(c.userID), env(b.userID))); r.status != 400 {
		t.Fatalf("envelope for the removed member: %d %s", r.status, r.raw)
	}
}

// While a backup has paused blob deletion, the deleted vaults' files stay
// for a later sweep, as housekeeping's own do.
func TestDeleteAccountLeavesFilesWhileBlobDeletionPaused(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(b)
	s.commit(b, v, change(b64(16), 0, s.blob(b, v)))
	until := fmt.Sprint(time.Now().Add(time.Hour).Unix())
	if err := s.store.SetSetting(housekeeping.KeyBlobDeletesPausedUntil, until); err != nil {
		t.Fatal(err)
	}
	if r := s.deleteAccount(a, b.userID, b.email); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	if got := s.fileNames(v); len(got) != 1 {
		t.Fatalf("files during the pause: %v", got)
	}
	keep := config.Periods{Versions: 30 * 24 * time.Hour, Deleted: 30 * 24 * time.Hour}
	if _, err := housekeeping.Run(context.Background(), s.store, blobs.NewDisk(filepath.Join(s.dataDir, "blobs")), time.Now().Add(49*time.Hour), keep); err != nil {
		t.Fatal(err)
	}
	if got := s.fileNames(v); len(got) != 0 {
		t.Fatalf("files after the sweep: %v", got)
	}
}

// A sign-up code stays spent after the account that used it is deleted: it
// admits nobody else, and the list says a deleted account used it.
func TestSignupCodeStaysUsedAfterItsAccountIsDeleted(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	if r := s.do("PATCH", "/admin/settings", a.token, map[string]any{"signupMode": "invite"}); r.status != 200 {
		t.Fatalf("invite mode: %d %s", r.status, r.raw)
	}
	id, code := s.newSignupCode(a, map[string]any{"note": "for Sam"})
	r, sam := s.signupWith("sam@example.com", map[string]any{"signupCode": code})
	if r.status != 200 {
		t.Fatalf("sign up with the code: %d %s", r.status, r.raw)
	}
	if r := s.deleteAccount(a, sam.userID, sam.email); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	for _, email := range []string{"sam@example.com", "eve@example.com"} {
		if r, _ := s.signupWith(email, map[string]any{"signupCode": code}); r.status != 403 || r.body["error"] != "bad_signup_code" {
			t.Fatalf("code reused by %s: %d %s", email, r.status, r.raw)
		}
	}
	list := s.do("GET", "/admin/signup-codes", a.token, nil)
	var codes []map[string]any
	if err := jsonUnmarshal(list.raw, &codes); err != nil || list.status != 200 || len(codes) != 1 {
		t.Fatalf("list: %d %s", list.status, list.raw)
	}
	if c := codes[0]; c["id"] != id || c["usedBy"] != "deleted" || c["usedByDeleted"] != true {
		t.Fatalf("listed: %v", c)
	}
	// A fresh code still admits the email again.
	_, fresh := s.newSignupCode(a, map[string]any{})
	if r, _ := s.signupWith("sam@example.com", map[string]any{"signupCode": fresh}); r.status != 200 {
		t.Fatalf("sign up again with a new code: %d %s", r.status, r.raw)
	}
}
