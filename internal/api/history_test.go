package api

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestKeyringRoundTripAndStale(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	if r := s.do("GET", "/me/keyring", a.token, nil); r.status != 200 || r.body["version"].(float64) != 0 || r.body["data"] != nil {
		t.Fatalf("empty: %d %s", r.status, r.raw)
	}
	d1 := b64(100)
	r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 0, "data": d1})
	if r.status != 200 || r.body["version"].(float64) != 1 || r.body["data"] != d1 {
		t.Fatalf("put1: %d %s", r.status, r.raw)
	}
	if r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 0, "data": b64(10)}); r.status != 409 || r.body["error"] != "stale" {
		t.Fatalf("stale: %d %s", r.status, r.raw)
	}
	if r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 5, "data": b64(10)}); r.status != 409 {
		t.Fatalf("future base: %d", r.status)
	}
	d2 := b64(50)
	if r := s.do("PUT", "/me/keyring", a.token, map[string]any{"baseVersion": 1, "data": d2}); r.status != 200 || r.body["version"].(float64) != 2 {
		t.Fatalf("put2: %d %s", r.status, r.raw)
	}
	// Another session of the same user sees it.
	l := s.login(a, "Phone")
	tok2 := l.body["token"].(string)
	if r := s.do("GET", "/me/keyring", tok2, nil); r.status != 200 || r.body["version"].(float64) != 2 || r.body["data"] != d2 {
		t.Fatalf("second session: %d %s", r.status, r.raw)
	}
	// Per user.
	if r := s.do("GET", "/me/keyring", b.token, nil); r.body["version"].(float64) != 0 {
		t.Fatalf("other user: %s", r.raw)
	}
	// Validation.
	big := base64.RawURLEncoding.EncodeToString(make([]byte, 1<<20+1))
	ok := base64.RawURLEncoding.EncodeToString(make([]byte, 1<<20))
	for name, data := range map[string]any{"empty": "", "bad": "!!not b64!!", "big": big, "null": nil, "num": 5} {
		if r := s.do("PUT", "/me/keyring", b.token, map[string]any{"baseVersion": 0, "data": data}); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := s.do("PUT", "/me/keyring", b.token, map[string]any{"baseVersion": -1, "data": b64(8)}); r.status != 400 {
		t.Fatalf("negative base: %d", r.status)
	}
	if r := s.do("PUT", "/me/keyring", b.token, map[string]any{"baseVersion": 0, "data": ok}); r.status != 200 {
		t.Fatalf("max size: %d", r.status)
	}
	if r := s.do("GET", "/me/keyring", "", nil); r.status != 401 {
		t.Fatalf("unauth: %d", r.status)
	}
}

func TestVersionsListsEveryChangeOfAFile(t *testing.T) {
	s, a, v := setupVault(t)
	f, g := b64(16), b64(16)
	s.commit(a, v, change(f, 0, nil), change(g, 0, nil))
	s.commit(a, v, change(f, 1, s.blob(a, v)))
	s.commit(a, v, change(f, 2, nil))
	r := s.do("GET", "/vaults/"+v+"/files/"+f+"/versions", a.token, nil)
	if r.status != 200 {
		t.Fatalf("status %d %s", r.status, r.raw)
	}
	var list []map[string]any
	if err := jsonUnmarshal(r.raw, &list); err != nil || len(list) != 3 {
		t.Fatalf("list: %v %s", err, r.raw)
	}
	for i, e := range list {
		if e["fileId"] != f || e["version"].(float64) != float64(i+1) || e["userId"] != a.userID || e["deviceId"] != a.deviceID {
			t.Fatalf("entry %d: %v", i, e)
		}
		for _, k := range []string{"seq", "baseVersion", "epoch", "deleted", "meta", "contentBlobId", "contentSize", "membershipVersion", "signature", "time"} {
			if _, ok := e[k]; !ok {
				t.Fatalf("entry %d lacks %s", i, k)
			}
		}
	}
	if list[0]["seq"].(float64) >= list[1]["seq"].(float64) || list[1]["seq"].(float64) >= list[2]["seq"].(float64) {
		t.Fatalf("order: %s", r.raw)
	}
	if list[1]["contentSize"].(float64) != 10 {
		t.Fatalf("size: %v", list[1])
	}
	// Unknown file: empty list. Invalid id: 400.
	if r := s.do("GET", "/vaults/"+v+"/files/"+b64(16)+"/versions", a.token, nil); r.status != 200 || strings.TrimSpace(string(r.raw)) != "[]" {
		t.Fatalf("unknown: %d %s", r.status, r.raw)
	}
	if r := s.do("GET", "/vaults/"+v+"/files/not$valid/versions", a.token, nil); r.status != 400 {
		t.Fatalf("invalid id: %d", r.status)
	}
}

func TestDeletedListsOnlyCurrentlyDeleted(t *testing.T) {
	s, a, v := setupVault(t)
	gone, back, live := b64(16), b64(16), b64(16)
	s.commit(a, v, change(gone, 0, nil), change(back, 0, nil), change(live, 0, nil))
	del := func(f string, base int) map[string]any {
		c := change(f, base, nil)
		c["deleted"] = true
		return c
	}
	res := s.commit(a, v, del(gone, 1), del(back, 1))
	s.commit(a, v, change(back, 2, nil))
	r := s.do("GET", "/vaults/"+v+"/deleted", a.token, nil)
	var list []map[string]any
	if err := jsonUnmarshal(r.raw, &list); r.status != 200 || err != nil || len(list) != 1 {
		t.Fatalf("deleted: %d %s", r.status, r.raw)
	}
	e := list[0]
	if e["fileId"] != gone || e["version"].(float64) != 2 || e["seq"] != res[0]["seq"] || len(e) != 3 {
		t.Fatalf("entry: %v", e)
	}
	// Re-deleting the re-created file lists it, ordered by seq.
	s.commit(a, v, del(back, 3))
	r = s.do("GET", "/vaults/"+v+"/deleted", a.token, nil)
	list = nil
	_ = jsonUnmarshal(r.raw, &list)
	if len(list) != 2 || list[0]["fileId"] != gone || list[1]["fileId"] != back || list[1]["version"].(float64) != 4 {
		t.Fatalf("after redelete: %s", r.raw)
	}
	// Empty vault answers [].
	v2 := s.createVault(a)
	if r := s.do("GET", "/vaults/"+v2+"/deleted", a.token, nil); r.status != 200 || strings.TrimSpace(string(r.raw)) != "[]" {
		t.Fatalf("empty: %d %s", r.status, r.raw)
	}
}

func TestNonMemberGets404(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	f := b64(16)
	s.commit(a, v, change(f, 0, nil))
	if r := s.do("GET", "/vaults/"+v+"/files/"+f+"/versions", b.token, nil); r.status != 404 {
		t.Fatalf("versions: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/deleted", b.token, nil); r.status != 404 {
		t.Fatalf("deleted: %d", r.status)
	}
	// A pending member (accepted, not yet activated) may read.
	id := s.mustInvite(a, v, "reader")
	if r := s.acceptInvite(b, id); r.status != 204 {
		t.Fatalf("accept: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/files/"+f+"/versions", b.token, nil); r.status != 200 {
		t.Fatalf("pending versions: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/deleted", b.token, nil); r.status != 200 {
		t.Fatalf("pending deleted: %d", r.status)
	}
	s.mustMembership(a, v, 2, "add", b.userID, "reader")
	if r := s.do("GET", "/vaults/"+v+"/deleted", b.token, nil); r.status != 200 {
		t.Fatalf("reader deleted: %d", r.status)
	}
}
