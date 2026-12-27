package api

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/config"
)

// signupWith signs up with extra sign-up fields, such as a sign-up code.
func (s *testServer) signupWith(email string, extra map[string]any) (resp, account) {
	s.t.Helper()
	key := b64(32)
	body := signupBody(email, key, "")
	for k, v := range extra {
		body[k] = v
	}
	r := s.do("POST", "/auth/signup", "", body)
	a := account{email: email, authKey: key}
	if r.status == 200 {
		a.token, a.userID, a.deviceID = r.body["token"].(string), r.body["userId"].(string), r.body["deviceId"].(string)
	}
	return r, a
}

func (s *testServer) newSignupCode(admin account, body map[string]any) (id, code string) {
	s.t.Helper()
	r := s.do("POST", "/admin/signup-codes", admin.token, body)
	if r.status != 200 {
		s.t.Fatalf("new sign-up code: %d %s", r.status, r.raw)
	}
	return r.body["id"].(string), r.body["code"].(string)
}

func (s *testServer) patchUser(admin account, id string, body map[string]any) resp {
	s.t.Helper()
	return s.do("PATCH", "/admin/users/"+id, admin.token, body)
}

func (s *testServer) adminUsers(admin account) map[string]map[string]any {
	s.t.Helper()
	r := s.do("GET", "/admin/users", admin.token, nil)
	if r.status != 200 {
		s.t.Fatalf("users: %d %s", r.status, r.raw)
	}
	var list []map[string]any
	if err := jsonUnmarshal(r.raw, &list); err != nil {
		s.t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, u := range list {
		out[u["email"].(string)] = u
	}
	return out
}

func TestAdminEndpointsNeedAdmin(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	routes := []struct{ method, path string }{
		{"GET", "/admin/users"},
		{"PATCH", "/admin/users/" + a.userID},
		{"GET", "/admin/users/" + b.userID + "/delete-preview"},
		// As a, its own account (refused as self); as b, a's without the
		// confirmation (refused as such).
		{"DELETE", "/admin/users/" + a.userID},
		{"GET", "/admin/settings"},
		{"PATCH", "/admin/settings"},
		{"GET", "/admin/housekeeping/preview"},
		{"POST", "/admin/signup-codes"},
		{"GET", "/admin/signup-codes"},
		{"DELETE", "/admin/signup-codes/" + b64(16)},
		{"POST", "/admin/housekeeping"},
		{"GET", "/admin/stats"},
	}
	check := func(who account, wantForbidden bool) {
		t.Helper()
		for _, rt := range routes {
			r := s.do(rt.method, rt.path, who.token, map[string]any{})
			if forbidden := r.status == 403 && r.body["error"] == "forbidden"; forbidden != wantForbidden {
				t.Fatalf("%s %s as %s: %d %s", rt.method, rt.path, who.email, r.status, r.raw)
			}
		}
	}
	for _, rt := range routes {
		if r := s.do(rt.method, rt.path, "", map[string]any{}); r.status != 401 {
			t.Fatalf("%s %s without a session: %d %s", rt.method, rt.path, r.status, r.raw)
		}
	}
	check(b, true)
	check(a, false)
	// Admin rights are read on every request: granting and removing them
	// takes effect at once.
	if r := s.patchUser(a, b.userID, map[string]any{"admin": true}); r.status != 200 || r.body["admin"] != true {
		t.Fatalf("make admin: %d %s", r.status, r.raw)
	}
	check(b, false)
	if r := s.patchUser(a, b.userID, map[string]any{"admin": false}); r.status != 200 {
		t.Fatalf("remove admin: %d %s", r.status, r.raw)
	}
	check(b, true)
	if me := s.do("GET", "/me", b.token, nil); me.body["isAdmin"] != false {
		t.Fatalf("me: %s", me.raw)
	}
}

func TestAdminUsersList(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	before := time.Now().UnixMilli()
	if r := s.login(b, "Phone"); r.status != 200 {
		t.Fatalf("login: %d %s", r.status, r.raw)
	}
	users := s.adminUsers(a)
	if len(users) != 2 {
		t.Fatalf("users: %v", users)
	}
	ua, ub := users["admin@example.com"], users["b@example.com"]
	if ua["id"] != a.userID || ua["admin"] != true || ub["id"] != b.userID || ub["admin"] != false {
		t.Fatalf("ids and admin: %v %v", ua, ub)
	}
	for _, u := range []map[string]any{ua, ub} {
		if len(u) != 8 {
			t.Fatalf("fields: %v", u)
		}
		if u["created"].(float64) <= 0 || u["lastSeen"].(float64) <= 0 || u["ownedBytes"] != 0.0 || u["quotaMB"] != nil || u["disabled"] != false {
			t.Fatalf("user: %v", u)
		}
	}
	if ub["lastSeen"].(float64) < float64(before) {
		t.Fatalf("lastSeen is not the newest device: %v", ub)
	}
	if r := s.patchUser(a, b.userID, map[string]any{"quotaMB": 500}); r.status != 200 || r.body["quotaMB"] != 500.0 {
		t.Fatalf("set quota: %d %s", r.status, r.raw)
	}
	if u := s.adminUsers(a)["b@example.com"]; u["quotaMB"] != 500.0 {
		t.Fatalf("quota: %v", u)
	}
	// Leaving quotaMB out keeps it; null goes back to the default.
	if r := s.patchUser(a, b.userID, map[string]any{}); r.status != 200 || r.body["quotaMB"] != 500.0 {
		t.Fatalf("empty patch: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(a, b.userID, map[string]any{"quotaMB": nil}); r.status != 200 || r.body["quotaMB"] != nil {
		t.Fatalf("clear quota: %d %s", r.status, r.raw)
	}
	for _, bad := range []map[string]any{{"quotaMB": -1}, {"quotaMB": 1.5}, {"quotaMB": "5"}, {"disabled": "yes"}} {
		if r := s.patchUser(a, b.userID, bad); r.status != 400 {
			t.Fatalf("%v: %d %s", bad, r.status, r.raw)
		}
	}
	if r := s.patchUser(a, b64(16), map[string]any{"disabled": true}); r.status != 404 {
		t.Fatalf("unknown user: %d %s", r.status, r.raw)
	}
}

func TestLastAdminCannotBeRemoved(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	if r := s.patchUser(a, a.userID, map[string]any{"admin": false}); r.status != 409 || r.body["error"] != "last_admin" {
		t.Fatalf("remove the only admin: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(a, a.userID, map[string]any{"disabled": true}); r.status != 409 || r.body["error"] != "self" {
		t.Fatalf("disable self: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(a, b.userID, map[string]any{"admin": true}); r.status != 200 {
		t.Fatalf("make admin: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(b, a.userID, map[string]any{"admin": false}); r.status != 200 || r.body["admin"] != false {
		t.Fatalf("remove another admin: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(b, b.userID, map[string]any{"admin": false}); r.status != 409 || r.body["error"] != "last_admin" {
		t.Fatalf("remove the last admin: %d %s", r.status, r.raw)
	}
	// A disabled admin cannot administer, so it does not count.
	if r := s.patchUser(b, a.userID, map[string]any{"admin": true}); r.status != 200 {
		t.Fatalf("make admin again: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(a, b.userID, map[string]any{"disabled": true}); r.status != 200 {
		t.Fatalf("disable the other admin: %d %s", r.status, r.raw)
	}
	if r := s.patchUser(a, a.userID, map[string]any{"admin": false}); r.status != 409 || r.body["error"] != "last_admin" {
		t.Fatalf("remove the last enabled admin: %d %s", r.status, r.raw)
	}
	if u := s.adminUsers(a); u["admin@example.com"]["admin"] != true {
		t.Fatalf("a refused change was kept: %v", u)
	}
}

func TestSettingsPrecedence(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.SignupMode = "invite"; c.DefaultQuotaMB = 100 })
	a := s.signup("admin@example.com")
	get := func() map[string]any {
		t.Helper()
		r := s.do("GET", "/admin/settings", a.token, nil)
		if r.status != 200 {
			t.Fatalf("settings: %d %s", r.status, r.raw)
		}
		return r.body
	}
	want := func(body map[string]any, key string, value any, source string) {
		t.Helper()
		v, _ := body[key].(map[string]any)
		if v["value"] != value || v["source"] != source {
			t.Fatalf("%s: %v", key, body)
		}
	}
	got := get()
	want(got, "signupMode", "invite", "env")
	want(got, "defaultQuotaMB", 100.0, "env")

	r := s.do("PATCH", "/admin/settings", a.token, map[string]any{"signupMode": "closed"})
	if r.status != 200 {
		t.Fatalf("patch: %d %s", r.status, r.raw)
	}
	want(r.body, "signupMode", "closed", "admin")
	got = get()
	want(got, "signupMode", "closed", "admin")
	want(got, "defaultQuotaMB", 100.0, "env")
	// The admin value is the one sign-up follows.
	if r, _ := s.signupWith("c@example.com", nil); r.status != 403 || r.body["error"] != "signup_closed" {
		t.Fatalf("closed by admin: %d %s", r.status, r.raw)
	}

	if r := s.do("PATCH", "/admin/settings", a.token, map[string]any{"defaultQuotaMB": 0}); r.status != 200 {
		t.Fatalf("quota: %d %s", r.status, r.raw)
	}
	want(get(), "defaultQuotaMB", 0.0, "admin")
	for _, bad := range []map[string]any{{"signupMode": "everyone"}, {"defaultQuotaMB": -1}, {"defaultQuotaMB": "10"}} {
		if r := s.do("PATCH", "/admin/settings", a.token, bad); r.status != 400 {
			t.Fatalf("%v: %d %s", bad, r.status, r.raw)
		}
	}
	// null hands a setting back to the environment.
	if r := s.do("PATCH", "/admin/settings", a.token, map[string]any{"signupMode": nil}); r.status != 200 {
		t.Fatalf("clear: %d %s", r.status, r.raw)
	}
	got = get()
	want(got, "signupMode", "invite", "env")
	want(got, "defaultQuotaMB", 0.0, "admin")
}

func TestRetentionSettingsRules(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.RetentionDays = 20 })
	a := s.signup("admin@example.com")
	want := func(versions float64, vSource string, deleted float64, dSource string) {
		t.Helper()
		r := s.do("GET", "/admin/settings", a.token, nil)
		v, _ := r.body["retentionDays"].(map[string]any)
		d, _ := r.body["deletedRetentionDays"].(map[string]any)
		if v["value"] != versions || v["source"] != vSource || d["value"] != deleted || d["source"] != dSource {
			t.Fatalf("settings: %s", r.raw)
		}
	}
	patch := func(body map[string]any, status int) {
		t.Helper()
		if r := s.do("PATCH", "/admin/settings", a.token, body); r.status != status {
			t.Fatalf("%v: %d %s", body, r.status, r.raw)
		}
	}
	want(20, "env", 90, "env")
	for _, bad := range []map[string]any{
		{"retentionDays": 0}, {"retentionDays": 36501}, {"retentionDays": "5"}, {"deletedRetentionDays": 36501},
		{"deletedRetentionDays": 19},
		{"retentionDays": 50, "deletedRetentionDays": 49},
		// A refused change keeps none of the others.
		{"signupMode": "closed", "deletedRetentionDays": 19},
	} {
		patch(bad, 400)
	}
	want(20, "env", 90, "env")
	if r := s.do("GET", "/admin/settings", a.token, nil); r.body["signupMode"].(map[string]any)["source"] != "env" {
		t.Fatalf("a refused change was kept: %s", r.raw)
	}
	patch(map[string]any{"retentionDays": 100, "deletedRetentionDays": 100}, 200)
	want(100, "admin", 100, "admin")
	// Handed back to the environment, the deleted period still never falls
	// below that of versions; nor does raising the latter alone.
	patch(map[string]any{"deletedRetentionDays": nil}, 200)
	want(100, "admin", 100, "env")
	patch(map[string]any{"retentionDays": 91}, 200)
	want(91, "admin", 91, "env")
	patch(map[string]any{"retentionDays": nil, "deletedRetentionDays": nil}, 200)
	want(20, "env", 90, "env")
	patch(map[string]any{"deletedRetentionDays": 20}, 200)
	want(20, "env", 20, "admin")
}

// An environment raised past a stored value never leaves deleted files kept
// for less than replaced versions, and the preview counts what the next run
// would remove once a change is made.
func TestStoredRetentionBelowTheEnvironment(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.RetentionDays, c.DeletedRetentionDays = 60, 90 })
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	file := b64(16)
	s.commit(a, v, change(file, 0, s.blob(a, v)))
	del := change(file, 1, nil)
	del["deleted"] = true
	s.commit(a, v, del)
	s.age(v, 45)
	if err := s.store.SetSetting(admin.KeyDeletedRetentionDays, "40"); err != nil {
		t.Fatal(err)
	}
	deletedDays := func(method string, body any, days float64) {
		t.Helper()
		r := s.do(method, "/admin/settings", a.token, body)
		d, _ := r.body["deletedRetentionDays"].(map[string]any)
		if r.status != 200 || d["value"] != days || d["source"] != "admin" {
			t.Fatalf("%s %v: %d %s", method, body, r.status, r.raw)
		}
	}
	preview := func(query string, deletedFiles float64) {
		t.Helper()
		r := s.do("GET", "/admin/housekeeping/preview"+query, a.token, nil)
		if r.status != 200 || r.body["deletedFiles"] != deletedFiles {
			t.Fatalf("preview %q: %d %s", query, r.status, r.raw)
		}
	}
	deletedDays("GET", nil, 60)
	deletedDays("PATCH", map[string]any{"signupMode": "closed"}, 60)
	preview("", 0)
	// Lowering the version period lets the stored 40 apply again, and the
	// preview says so beforehand.
	preview("?retentionDays=50", 0)
	deletedDays("PATCH", map[string]any{"retentionDays": 50}, 50)
	preview("", 0)
	preview("?retentionDays=30", 1)
	if r := s.do("GET", "/admin/housekeeping/preview?retentionDays=50&deletedRetentionDays=40", a.token, nil); r.status != 400 {
		t.Fatalf("explicit value below the versions': %d %s", r.status, r.raw)
	}
	deletedDays("PATCH", map[string]any{"retentionDays": 30}, 40)
	if r := s.do("POST", "/admin/housekeeping", a.token, nil); r.status != 200 || r.body["tombstones"] != 1.0 {
		t.Fatalf("run: %d %s", r.status, r.raw)
	}
}

func TestSignupCodeLifecycle(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.SignupMode = "invite" })
	a := s.signup("admin@example.com")

	r := s.do("POST", "/admin/signup-codes", a.token, map[string]any{"note": "for Sam"})
	if r.status != 200 {
		t.Fatalf("create: %d %s", r.status, r.raw)
	}
	id, code := r.body["id"].(string), r.body["code"].(string)
	if raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(code); err != nil || len(raw) != 16 {
		t.Fatalf("code %q: %v", code, err)
	}
	if exp := int64(r.body["expiresAt"].(float64)); exp < inDays(7)-60_000 || exp > inDays(7)+60_000 {
		t.Fatalf("default expiry: %d", exp)
	}

	if r, _ := s.signupWith("sam@example.com", nil); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("no code: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("sam@example.com", map[string]any{"signupCode": "AAAAAAAAAAAAAAAAAAAAAAAAAA"}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("wrong code: %d %s", r.status, r.raw)
	}
	// Without a code, a taken email is not revealed.
	if r, _ := s.signupWith("admin@example.com", nil); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("taken email, no code: %d %s", r.status, r.raw)
	}
	// Case and spaces around the code do not matter.
	r, sam := s.signupWith("sam@example.com", map[string]any{"signupCode": " " + strings.ToLower(code) + " "})
	if r.status != 200 || r.body["isAdmin"] != false {
		t.Fatalf("with code: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("eve@example.com", map[string]any{"signupCode": code}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("reused code: %d %s", r.status, r.raw)
	}

	list := s.do("GET", "/admin/signup-codes", a.token, nil)
	var codes []map[string]any
	if err := jsonUnmarshal(list.raw, &codes); err != nil || list.status != 200 || len(codes) != 1 {
		t.Fatalf("list: %d %s", list.status, list.raw)
	}
	if c := codes[0]; c["id"] != id || c["note"] != "for Sam" || c["usedBy"] != sam.userID || c["created"].(float64) <= 0 || c["expiresAt"].(float64) <= 0 || len(c) != 5 {
		t.Fatalf("listed: %v", c)
	}
	if strings.Contains(string(list.raw), code) || strings.Contains(strings.ToLower(string(list.raw)), strings.ToLower(code)) {
		t.Fatal("the list shows the code")
	}

	expiredID, expired := s.newSignupCode(a, map[string]any{"days": 30})
	if _, err := s.store.DB.Exec(`UPDATE signup_codes SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixMilli(), expiredID); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.signupWith("old@example.com", map[string]any{"signupCode": expired}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("expired code: %d %s", r.status, r.raw)
	}

	deletedID, deleted := s.newSignupCode(a, map[string]any{"days": 1})
	if r := s.do("DELETE", "/admin/signup-codes/"+deletedID, a.token, nil); r.status != 204 {
		t.Fatalf("delete: %d %s", r.status, r.raw)
	}
	if r := s.do("DELETE", "/admin/signup-codes/"+deletedID, a.token, nil); r.status != 404 {
		t.Fatalf("delete again: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("gone@example.com", map[string]any{"signupCode": deleted}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("deleted code: %d %s", r.status, r.raw)
	}

	for _, bad := range []map[string]any{{"days": 31}, {"days": -1}, {"note": strings.Repeat("n", 201)}} {
		if r := s.do("POST", "/admin/signup-codes", a.token, bad); r.status != 400 {
			t.Fatalf("%v: %d %s", bad, r.status, r.raw)
		}
	}
}

func TestSignupWithVaultInvite(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.SignupMode = "invite" })
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	inv := s.mustInvite(a, v, "editor")

	if r, _ := s.signupWith("x@example.com", map[string]any{"inviteId": b64(16)}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("unknown invite: %d %s", r.status, r.raw)
	}
	r, b := s.signupWith("b@example.com", map[string]any{"inviteId": inv})
	if r.status != 200 {
		t.Fatalf("with invite: %d %s", r.status, r.raw)
	}
	// The invite is not consumed: b accepts it afterwards.
	if g := s.do("GET", "/invites/"+inv, b.token, nil); g.status != 200 {
		t.Fatalf("invite after sign-up: %d %s", g.status, g.raw)
	}
	if r := s.acceptInvite(b, inv); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("c@example.com", map[string]any{"inviteId": inv}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("accepted invite: %d %s", r.status, r.raw)
	}

	old := s.mustInvite(a, v, "reader")
	if _, err := s.store.DB.Exec(`UPDATE invites SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixMilli(), old); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.signupWith("d@example.com", map[string]any{"inviteId": old}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("expired invite: %d %s", r.status, r.raw)
	}

	// An invite from a disabled owner admits nobody.
	bv := s.createVault(b)
	binv := s.mustInvite(b, bv, "editor")
	if r := s.patchUser(a, b.userID, map[string]any{"disabled": true}); r.status != 200 {
		t.Fatalf("disable: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("e@example.com", map[string]any{"inviteId": binv}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("disabled owner's invite: %d %s", r.status, r.raw)
	}
}

func TestDisableEndsSessionsAndKeepsVaults(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	c := s.signup("c@example.com")
	v := s.createVault(b)
	s.addMember(b, v, 2, c, "editor")
	if r := s.login(b, "Phone"); r.status != 200 {
		t.Fatalf("second device: %d %s", r.status, r.raw)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bws := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, bws, map[string]any{"auth": b.token}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, bws, c, v)
	cws := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, cws, map[string]any{"auth": c.token}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, cws, c, v)

	r := s.patchUser(a, b.userID, map[string]any{"disabled": true})
	if r.status != 200 || r.body["disabled"] != true {
		t.Fatalf("disable: %d %s", r.status, r.raw)
	}
	// The socket closes now, not at the next 30-second session check.
	start := time.Now()
	var err error
	for err == nil {
		// Skip the notice of c's last commit.
		_, _, err = bws.Read(ctx)
	}
	if websocket.CloseStatus(err) != 4001 {
		t.Fatalf("disabled user's socket: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("socket closed too late")
	}
	if me := s.do("GET", "/me", b.token, nil); me.status != 401 {
		t.Fatalf("old session: %d %s", me.status, me.raw)
	}
	var n int
	if err := s.store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM sessions WHERE user_id = ?) + (SELECT COUNT(*) FROM devices WHERE user_id = ?)`, b.userID, b.userID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions and devices left: %d %v", n, err)
	}

	// The vault and its members stay; the member keeps syncing.
	s.commit(c, v, change(b64(16), 0, nil))
	var msg struct {
		VaultID string `json:"vaultId"`
	}
	if err := wsjson.Read(ctx, cws, &msg); err != nil || msg.VaultID != v {
		t.Fatalf("member's socket: %v %+v", err, msg)
	}
	if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ?`, v).Scan(&n); err != nil || n != 2 {
		t.Fatalf("members: %d %v", n, err)
	}

	if r := s.login(b, "Laptop"); r.status != 403 || r.body["error"] != "account_disabled" {
		t.Fatalf("login while disabled: %d %s", r.status, r.raw)
	}
	// A wrong password says nothing about the account.
	if r := s.login(account{email: b.email, authKey: b64(32)}, "Laptop"); r.status != 401 || r.body["error"] != "bad_credentials" {
		t.Fatalf("wrong password while disabled: %d %s", r.status, r.raw)
	}
	if u := s.adminUsers(a)["b@example.com"]; u["disabled"] != true {
		t.Fatalf("listed: %v", u)
	}

	if r := s.patchUser(a, b.userID, map[string]any{"disabled": false}); r.status != 200 || r.body["disabled"] != false {
		t.Fatalf("enable: %d %s", r.status, r.raw)
	}
	l := s.login(b, "Laptop")
	if l.status != 200 {
		t.Fatalf("login after enable: %d %s", l.status, l.raw)
	}
	if r := s.do("GET", "/vaults/"+v+"/changes?since=0", l.body["token"].(string), nil); r.status != 200 || r.body["headSeq"].(float64) < 3 {
		t.Fatalf("vault after enable: %d %s", r.status, r.raw)
	}
}

// A session that outlives its account's disabling, such as one created by a
// login racing the change, is still refused.
func TestDisabledAccountSessionRefused(t *testing.T) {
	s := newTestServer(t)
	s.signup("admin@example.com")
	b := s.signup("b@example.com")
	if _, err := s.store.DB.Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, b.userID); err != nil {
		t.Fatal(err)
	}
	if r := s.do("GET", "/me", b.token, nil); r.status != 401 || r.body["error"] != "session_revoked" {
		t.Fatalf("disabled account's session: %d %s", r.status, r.raw)
	}
}

func TestVaultInviteAdmitsOneSignup(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.SignupMode = "invite" })
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	inv := s.mustInvite(a, v, "editor")
	r, b := s.signupWith("b@example.com", map[string]any{"inviteId": inv})
	if r.status != 200 {
		t.Fatalf("first sign-up: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("c@example.com", map[string]any{"inviteId": inv}); r.status != 403 || r.body["error"] != "bad_signup_code" {
		t.Fatalf("second sign-up with the same invite: %d %s", r.status, r.raw)
	}
	var admitted string
	if err := s.store.DB.QueryRow(`SELECT signup_user FROM invites WHERE id = ?`, inv).Scan(&admitted); err != nil || admitted != b.userID {
		t.Fatalf("admitted account: %q %v", admitted, err)
	}
	// The invite still lets the new account join the vault.
	if r := s.acceptInvite(b, inv); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	// A failed sign-up does not use the invite up.
	other := s.mustInvite(a, v, "reader")
	if r, _ := s.signupWith("admin@example.com", map[string]any{"inviteId": other}); r.status != 409 || r.body["error"] != "email_taken" {
		t.Fatalf("taken email: %d %s", r.status, r.raw)
	}
	if r, _ := s.signupWith("d@example.com", map[string]any{"inviteId": other}); r.status != 200 {
		t.Fatalf("after a failed sign-up: %d %s", r.status, r.raw)
	}
}

func TestLastActiveSurvivesDisablingAndIsWrittenAtMostOnceAMinute(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	setSeen := func(ms int64) {
		t.Helper()
		if _, err := s.store.DB.Exec(`UPDATE users SET last_seen = ? WHERE id = ?`, ms, b.userID); err != nil {
			t.Fatal(err)
		}
	}
	seen := func() int64 {
		t.Helper()
		var ms int64
		if err := s.store.DB.QueryRow(`SELECT last_seen FROM users WHERE id = ?`, b.userID).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	now := time.Now().UnixMilli()
	// Seen 30 seconds ago: a request does not write it again.
	setSeen(now - 30_000)
	s.do("GET", "/me", b.token, nil)
	if got := seen(); got != now-30_000 {
		t.Fatalf("written again within a minute: %d", got)
	}
	// Over a minute ago: it is.
	setSeen(now - 61_000)
	s.do("GET", "/me", b.token, nil)
	if got := seen(); got < now {
		t.Fatalf("not written after a minute: %d (now %d)", got, now)
	}
	last := s.adminUsers(a)["b@example.com"]["lastSeen"].(float64)
	if last < float64(now) {
		t.Fatalf("lastSeen in the list: %v", last)
	}
	// Disabling deletes the devices, not when the account was last active.
	if r := s.patchUser(a, b.userID, map[string]any{"disabled": true}); r.status != 200 || r.body["lastSeen"] != last {
		t.Fatalf("disable: %d %s", r.status, r.raw)
	}
	if got := s.adminUsers(a)["b@example.com"]["lastSeen"]; got != last {
		t.Fatalf("lastSeen after disabling: %v, want %v", got, last)
	}
}
