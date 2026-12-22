package api

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tessera-notes/tessera-server/internal/config"
)

func vaultBody(id, userID string) map[string]any {
	return map[string]any{
		"id": id, "encName": b64(40),
		"membership": map[string]any{"record": map[string]any{"vaultId": id, "version": 1, "prev": nil, "op": "create", "userId": userID, "role": "owner", "boxPublic": b64(32), "signPublic": b64(32)}, "signature": b64(64)},
		"epoch":      map[string]any{"record": map[string]any{"vaultId": id, "epoch": 1, "members": []string{userID}, "envelopeHashes": map[string]any{userID: b64(32)}}, "signature": b64(64)},
		"envelope":   b64(80),
	}
}

func (s *testServer) createVault(a account) string {
	s.t.Helper()
	id := b64(16)
	r := s.do("POST", "/vaults", a.token, vaultBody(id, a.userID))
	if r.status != 200 || r.body["id"] != id {
		s.t.Fatalf("create vault: %d %s", r.status, r.raw)
	}
	return id
}

func TestCreateVaultStoresGenesisAndEpoch(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	id := b64(16)
	body := vaultBody(id, a.userID)
	if r := s.do("POST", "/vaults", a.token, body); r.status != 200 {
		t.Fatalf("create: %d %s", r.status, r.raw)
	}
	if r := s.do("POST", "/vaults", a.token, body); r.status != 409 {
		t.Fatalf("duplicate id: %d", r.status)
	}
	bad := vaultBody(b64(16), "someone-else-entirely1")
	if r := s.do("POST", "/vaults", a.token, bad); r.status != 400 {
		t.Fatalf("record for another user: %d", r.status)
	}
	list := s.do("GET", "/vaults", a.token, nil)
	var vaults []map[string]any
	jsonUnmarshal(list.raw, &vaults)
	if len(vaults) != 1 || vaults[0]["id"] != id || vaults[0]["role"] != "owner" || vaults[0]["encName"] != body["encName"] || vaults[0]["headSeq"].(float64) != 0 {
		t.Fatalf("list: %s", list.raw)
	}
	keys := s.do("GET", "/vaults/"+id+"/keys", a.token, nil)
	m := keys.body["membership"].([]any)[0].(map[string]any)
	e := keys.body["epochs"].([]any)[0].(map[string]any)
	env := keys.body["envelopes"].([]any)[0].(map[string]any)
	wantM := body["membership"].(map[string]any)
	if m["version"].(float64) != 1 || m["signature"] != wantM["signature"] || m["record"].(map[string]any)["userId"] != a.userID {
		t.Fatalf("membership: %v", m)
	}
	if e["epoch"].(float64) != 1 || e["signature"] != body["epoch"].(map[string]any)["signature"] {
		t.Fatalf("epoch: %v", e)
	}
	if env["epoch"].(float64) != 1 || env["sealed"] != body["envelope"] {
		t.Fatalf("envelope: %v", env)
	}
}

func TestOtherUsersCannotSeeVault(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	b := s.signup("b@example.com")
	id := s.createVault(a)
	for _, path := range []string{"/vaults/" + id + "/keys", "/vaults/" + id + "/blobs/" + b64(16)} {
		if r := s.do("GET", path, b.token, nil); r.status != 404 {
			t.Fatalf("%s: %d", path, r.status)
		}
	}
	if r := s.do("PUT", "/vaults/"+id+"/blobs/"+b64(16), b.token, []byte("x")); r.status != 404 {
		t.Fatalf("put by stranger: %d", r.status)
	}
	list := s.do("GET", "/vaults", b.token, nil)
	if string(bytes.TrimSpace(list.raw)) != "[]" {
		t.Fatalf("stranger list: %s", list.raw)
	}
}

func TestBlobRoundTrip(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	id := s.createVault(a)
	data := bytes.Repeat([]byte("cipher"), 5000)
	blob := b64(16)
	r := s.do("PUT", "/vaults/"+id+"/blobs/"+blob, a.token, data)
	if r.status != 201 || r.body["size"].(float64) != float64(len(data)) {
		t.Fatalf("put: %d %s", r.status, r.raw)
	}
	g := s.do("GET", "/vaults/"+id+"/blobs/"+blob, a.token, nil)
	if g.status != 200 || !bytes.Equal(g.raw, data) {
		t.Fatalf("get: %d len %d", g.status, len(g.raw))
	}
	for _, badID := range []string{"short", "../../etc/passwd0000000", b64(16) + "x"} {
		if r := s.do("PUT", "/vaults/"+id+"/blobs/"+badID, a.token, data); r.status != 400 && r.status != 404 {
			t.Fatalf("bad id %q: %d", badID, r.status)
		}
	}
	if r := s.do("PUT", "/vaults/"+id+"/blobs/short", a.token, data); r.status != 400 {
		t.Fatalf("short id: %d", r.status)
	}
}

func TestBlobTooLarge(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.MaxFileMB = 1 })
	a := s.signup("a@example.com")
	id := s.createVault(a)
	blob := b64(16)
	r := s.do("PUT", "/vaults/"+id+"/blobs/"+blob, a.token, make([]byte, 1<<20+1))
	if r.status != 413 || r.body["error"] != "too_large" {
		t.Fatalf("too large: %d %s", r.status, r.raw)
	}
	if g := s.do("GET", "/vaults/"+id+"/blobs/"+blob, a.token, nil); g.status != 404 {
		t.Fatalf("blob kept: %d", g.status)
	}
	entries, _ := os.ReadDir(filepath.Join(s.dataDir, "blobs", id))
	if len(entries) != 0 {
		t.Fatalf("files left: %v", entries)
	}
	if r := s.do("PUT", "/vaults/"+id+"/blobs/"+blob, a.token, make([]byte, 1<<20)); r.status != 201 {
		t.Fatalf("exactly the limit: %d", r.status)
	}
}

func TestBlobWriteOnce(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	id := s.createVault(a)
	blob := b64(16)
	if r := s.do("PUT", "/vaults/"+id+"/blobs/"+blob, a.token, []byte("one")); r.status != 201 {
		t.Fatal(r.status)
	}
	if r := s.do("PUT", "/vaults/"+id+"/blobs/"+blob, a.token, []byte("two")); r.status != 409 || r.body["error"] != "exists" {
		t.Fatalf("second put: %d %s", r.status, r.raw)
	}
	if g := s.do("GET", "/vaults/"+id+"/blobs/"+blob, a.token, nil); string(g.raw) != "one" {
		t.Fatal("blob overwritten")
	}
}
