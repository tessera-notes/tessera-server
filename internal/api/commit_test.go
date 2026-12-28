package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func change(fileID string, base int, blob any) map[string]any {
	return map[string]any{"fileId": fileID, "baseVersion": base, "epoch": 1, "deleted": false, "meta": b64(90), "contentBlobId": blob, "membershipVersion": 1, "signature": b64(64)}
}

func (s *testServer) blob(a account, vault string) string {
	id := b64(16)
	if r := s.do("PUT", "/vaults/"+vault+"/blobs/"+id, a.token, []byte("ciphertext")); r.status != 201 {
		s.t.Fatalf("blob: %d", r.status)
	}
	return id
}

func (s *testServer) commit(a account, vault string, changes ...map[string]any) []map[string]any {
	s.t.Helper()
	r := s.do("POST", "/vaults/"+vault+"/commit", a.token, map[string]any{"changes": changes})
	if r.status != 200 {
		s.t.Fatalf("commit: %d %s", r.status, r.raw)
	}
	out := []map[string]any{}
	for _, x := range r.body["results"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func setupVault(t *testing.T) (*testServer, account, string) {
	s := newTestServer(t)
	a := s.signup("a@example.com")
	return s, a, s.createVault(a)
}

func TestCommitNewFile(t *testing.T) {
	s, a, v := setupVault(t)
	f := b64(16)
	res := s.commit(a, v, change(f, 0, s.blob(a, v)))
	if res[0]["ok"] != true || res[0]["seq"].(float64) != 1 || res[0]["version"].(float64) != 1 || res[0]["fileId"] != f {
		t.Fatalf("result: %v", res)
	}
	r := s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	ch := r.body["changes"].([]any)[0].(map[string]any)
	if r.body["headSeq"].(float64) != 1 || ch["version"].(float64) != 1 || ch["contentSize"].(float64) != 10 || ch["userId"] != a.userID || ch["deviceId"] != a.deviceID || ch["time"].(float64) == 0 {
		t.Fatalf("changes: %s", r.raw)
	}
	list := s.do("GET", "/vaults", a.token, nil)
	if !strings.Contains(string(list.raw), `"headSeq":1`) {
		t.Fatalf("headSeq not updated: %s", list.raw)
	}
	folder := change(b64(16), 0, nil)
	if res := s.commit(a, v, folder); res[0]["ok"] != true {
		t.Fatalf("folder without blob: %v", res)
	}
}

func TestCommitStale(t *testing.T) {
	s, a, v := setupVault(t)
	f := b64(16)
	s.commit(a, v, change(f, 0, s.blob(a, v)))
	s.commit(a, v, change(f, 1, s.blob(a, v)))
	res := s.commit(a, v, change(f, 1, s.blob(a, v)))
	if res[0]["ok"] != false || res[0]["error"] != "stale" || res[0]["currentVersion"].(float64) != 2 {
		t.Fatalf("stale: %v", res)
	}
	res = s.commit(a, v, change(b64(16), 3, s.blob(a, v)))
	if res[0]["error"] != "stale" || res[0]["currentVersion"].(float64) != 0 {
		t.Fatalf("new file with base 3: %v", res)
	}
	r := s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	if r.body["headSeq"].(float64) != 2 {
		t.Fatalf("stale commit appended: %s", r.raw)
	}
}

func TestCommitMissingBlob(t *testing.T) {
	s, a, v := setupVault(t)
	res := s.commit(a, v, change(b64(16), 0, b64(16)))
	if res[0]["ok"] != false || res[0]["error"] != "missing_blob" {
		t.Fatalf("got %v", res)
	}
	other := s.createVault(a)
	res = s.commit(a, v, change(b64(16), 0, s.blob(a, other)))
	if res[0]["error"] != "missing_blob" {
		t.Fatalf("blob from another vault: %v", res)
	}
}

func TestCommitUnknownEpoch(t *testing.T) {
	s, a, v := setupVault(t)
	c := change(b64(16), 0, s.blob(a, v))
	c["epoch"] = 2
	if res := s.commit(a, v, c); res[0]["error"] != "bad_epoch" {
		t.Fatalf("got %v", res)
	}
}

// After a rotation, a device still on the old key must not keep writing
// under the epoch a removed member holds.
func TestCommitUnderOlderEpochIsStaleEpoch(t *testing.T) {
	s, a, v := setupVault(t)
	env := map[string]any{"userId": a.userID, "sealed": b64(80)}
	if r := s.do("POST", "/vaults/"+v+"/epochs", a.token, epochBody(v, 2, env)); r.status != 204 {
		t.Fatalf("epoch 2: %d %s", r.status, r.raw)
	}
	res := s.commit(a, v, change(b64(16), 0, s.blob(a, v)))
	if res[0]["ok"] != false || res[0]["error"] != "stale_epoch" {
		t.Fatalf("commit at epoch 1 after rotation: %v", res)
	}
	r := s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	if r.body["headSeq"].(float64) != 0 {
		t.Fatalf("stale epoch commit appended: %s", r.raw)
	}
	c := change(b64(16), 0, s.blob(a, v))
	c["epoch"] = 2
	if res := s.commit(a, v, c); res[0]["ok"] != true {
		t.Fatalf("commit at the newest epoch: %v", res)
	}
}

func TestBatchCommitIsPerItem(t *testing.T) {
	s, a, v := setupVault(t)
	f := b64(16)
	s.commit(a, v, change(f, 0, s.blob(a, v)))
	g := b64(16)
	res := s.commit(a, v, change(f, 0, s.blob(a, v)), change(g, 0, s.blob(a, v)))
	if res[0]["error"] != "stale" || res[1]["ok"] != true || res[1]["seq"].(float64) != 2 {
		t.Fatalf("got %v", res)
	}
}

func TestCommitByStrangerOrMalformed(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	if r := s.do("POST", "/vaults/"+v+"/commit", b.token, map[string]any{"changes": []any{change(b64(16), 0, nil)}}); r.status != 404 {
		t.Fatalf("stranger: %d", r.status)
	}
	bad := change("nope", 0, nil)
	if r := s.do("POST", "/vaults/"+v+"/commit", a.token, map[string]any{"changes": []any{bad}}); r.status != 400 {
		t.Fatalf("bad file id: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/changes?since=0", b.token, nil); r.status != 404 {
		t.Fatalf("stranger changes: %d", r.status)
	}
}

func TestChangesSincePaginates(t *testing.T) {
	s, a, v := setupVault(t)
	for i := 0; i < 7; i++ {
		s.commit(a, v, change(b64(16), 0, nil))
	}
	r := s.do("GET", "/vaults/"+v+"/changes?since=2&limit=3", a.token, nil)
	chs := r.body["changes"].([]any)
	if len(chs) != 3 || r.body["headSeq"].(float64) != 7 {
		t.Fatalf("page: %s", r.raw)
	}
	for i, c := range chs {
		if c.(map[string]any)["seq"].(float64) != float64(3+i) {
			t.Fatalf("order: %s", r.raw)
		}
	}
	r = s.do("GET", "/vaults/"+v+"/changes?since=7", a.token, nil)
	if len(r.body["changes"].([]any)) != 0 {
		t.Fatalf("past head: %s", r.raw)
	}
	if r := s.do("GET", "/vaults/"+v+"/changes?since=-1", a.token, nil); r.status != 400 {
		t.Fatalf("negative since: %d", r.status)
	}
}

func TestCommitIsAtomicUnderConcurrency(t *testing.T) {
	s, a, v := setupVault(t)
	f := b64(16)
	s.commit(a, v, change(f, 0, nil))
	var wg sync.WaitGroup
	var mu sync.Mutex
	oks := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := s.do("POST", "/vaults/"+v+"/commit", a.token, map[string]any{"changes": []any{change(f, 1, nil)}})
			if r.status == 200 && r.body["results"].([]any)[0].(map[string]any)["ok"] == true {
				mu.Lock()
				oks++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if oks != 1 {
		t.Fatalf("%d commits succeeded", oks)
	}
}

func TestWebSocketGetsSeq(t *testing.T) {
	s, a, v := setupVault(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(s.URL, "http") + "/api/v1/ws?token=" + a.token
	c, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err := wsjson.Write(ctx, c, map[string]any{"subscribe": []string{v}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	s.commit(a, v, change(b64(16), 0, nil))
	readCtx, cancel2 := context.WithTimeout(ctx, time.Second)
	defer cancel2()
	var msg struct {
		VaultID string `json:"vaultId"`
		Seq     int64  `json:"seq"`
	}
	if err := wsjson.Read(readCtx, c, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.VaultID != v || msg.Seq != 1 {
		t.Fatalf("got %+v", msg)
	}
	if _, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/api/v1/ws?token=bogus", nil); err == nil {
		t.Fatal("bogus token accepted")
	}
}

func TestCORSAllowsAppOrigins(t *testing.T) {
	s := newTestServer(t)
	req, _ := http.NewRequest("OPTIONS", s.URL+"/api/v1/me", nil)
	req.Header.Set("Origin", "https://localhost")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(strings.ToLower(res.Header.Get("Access-Control-Allow-Headers")), "authorization") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	// The admin routes use PATCH.
	if !strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), "PATCH") {
		t.Fatalf("preflight methods: %v", res.Header)
	}
	r, _ := http.Get(s.URL + "/api/v1/health")
	if r.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal(fmt.Sprint("no CORS header on GET: ", r.Header))
	}
}

func TestChangesCarryTheGeneration(t *testing.T) {
	s, a, v := setupVault(t)
	s.commit(a, v, change(b64(16), 0, nil))
	gen, err := s.store.Setting("server_generation")
	if err != nil || gen == "" {
		t.Fatalf("generation: %q %v", gen, err)
	}
	r := s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	if r.body["generation"] != gen {
		t.Fatalf("generation in changes: %s", r.raw)
	}
	// No restore record: no restoredHead.
	if _, ok := r.body["restoredHead"]; ok {
		t.Fatalf("restoredHead without a restore: %s", r.raw)
	}
	s.recordRestore(gen, map[string]int64{v: 1})
	r = s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	if r.body["restoredHead"] != float64(1) || r.body["generation"] != gen {
		t.Fatalf("after a restore: %s", r.raw)
	}
	// Another vault of the same server has no record.
	other := s.createVault(a)
	r = s.do("GET", "/vaults/"+other+"/changes?since=0", a.token, nil)
	if _, ok := r.body["restoredHead"]; ok || r.body["generation"] != gen {
		t.Fatalf("a vault without a record: %s", r.raw)
	}
}

// recordRestore adds a restore to the server's history as the restore
// command does, with the given heads, and makes gen the generation.
func (s *testServer) recordRestore(gen string, heads map[string]int64) {
	s.t.Helper()
	var seq int64
	if err := s.store.DB.QueryRow(`INSERT INTO restores (generation, at) VALUES (?, 1) RETURNING seq`, gen).Scan(&seq); err != nil {
		s.t.Fatal(err)
	}
	for v, h := range heads {
		if _, err := s.store.DB.Exec(`INSERT INTO restore_heads (restore_seq, vault_id, head_seq) VALUES (?,?,?)`, seq, v, h); err != nil {
			s.t.Fatal(err)
		}
	}
	if err := s.store.SetSetting("server_generation", gen); err != nil {
		s.t.Fatal(err)
	}
}

// restoresOf returns the restores of a changes answer as generation and
// head ("-" for none), in order.
func restoresOf(t *testing.T, r resp) []string {
	t.Helper()
	list, ok := r.body["restores"].([]any)
	if !ok {
		t.Fatalf("no restores list: %s", r.raw)
	}
	out := []string{}
	for _, x := range list {
		m := x.(map[string]any)
		head := "-"
		if h, ok := m["restoredHead"]; ok {
			head = fmt.Sprint(h)
		}
		out = append(out, fmt.Sprint(m["generation"], ":", head))
	}
	return out
}

func TestChangesReportRestoreChain(t *testing.T) {
	s, a, v := setupVault(t)
	f := b64(16)
	s.commit(a, v, change(f, 0, nil))
	s.commit(a, v, change(f, 1, nil))
	s.commit(a, v, change(f, 2, nil))
	first, _ := s.store.Setting("server_generation")
	// Two restores in a row: the vault was at 3, then at 2. A vault made
	// between them has a head at the second only.
	s.recordRestore("gen-one", map[string]int64{v: 3})
	later := s.createVault(a)
	s.recordRestore("gen-two", map[string]int64{v: 2, later: 0})

	changes := func(vault, query string) resp {
		t.Helper()
		r := s.do("GET", "/vaults/"+vault+"/changes?since=0"+query, a.token, nil)
		if r.status != 200 {
			t.Fatalf("changes: %d %s", r.status, r.raw)
		}
		return r
	}
	same := func(got []string, want ...string) bool {
		return fmt.Sprint(got) == fmt.Sprint(want)
	}
	// The generation a device knew before both lists both, in order.
	r := changes(v, "&since_generation="+first)
	if got := restoresOf(t, r); !same(got, "gen-one:3", "gen-two:2") {
		t.Fatalf("since the first generation: %v", got)
	}
	// The 3a fields describe the latest restore.
	if r.body["generation"] != "gen-two" || r.body["restoredHead"] != float64(2) {
		t.Fatalf("3a fields: %s", r.raw)
	}
	if got := restoresOf(t, changes(v, "&since_generation=gen-one")); !same(got, "gen-two:2") {
		t.Fatalf("since the first restore: %v", got)
	}
	if got := restoresOf(t, changes(v, "&since_generation=gen-two")); !same(got) {
		t.Fatalf("since the latest restore: %v", got)
	}
	// A generation older than the history, or none, gets every restore.
	for _, q := range []string{"&since_generation=" + b64(16), ""} {
		if got := restoresOf(t, changes(v, q)); !same(got, "gen-one:3", "gen-two:2") {
			t.Fatalf("%q: %v", q, got)
		}
	}
	// The vault made between the restores had no head at the first.
	if got := restoresOf(t, changes(later, "&since_generation="+first)); !same(got, "gen-one:-", "gen-two:0") {
		t.Fatalf("later vault: %v", got)
	}
}

func TestCommitTimesNeverGoBack(t *testing.T) {
	s, a, v := setupVault(t)
	f, g := b64(16), b64(16)
	s.commit(a, v, change(f, 0, nil))
	// The clock was an hour ahead when the first change was written, and
	// has since been put right.
	ahead := time.Now().Add(time.Hour).UnixMilli()
	if _, err := s.store.DB.Exec(`UPDATE changes SET time = ? WHERE vault_id = ?`, ahead, v); err != nil {
		t.Fatal(err)
	}
	s.commit(a, v, change(f, 1, nil), change(g, 0, nil))
	r := s.do("GET", "/vaults/"+v+"/changes?since=0", a.token, nil)
	list := r.body["changes"].([]any)
	if len(list) != 3 {
		t.Fatalf("changes: %s", r.raw)
	}
	for i, x := range list {
		if tm := int64(x.(map[string]any)["time"].(float64)); tm < ahead {
			t.Fatalf("change %d went back in time: %d < %d", i, tm, ahead)
		}
	}
	// Another vault keeps its own times.
	other := s.createVault(a)
	before := time.Now().UnixMilli()
	s.commit(a, other, change(b64(16), 0, nil))
	r = s.do("GET", "/vaults/"+other+"/changes?since=0", a.token, nil)
	if tm := int64(r.body["changes"].([]any)[0].(map[string]any)["time"].(float64)); tm < before || tm >= ahead {
		t.Fatalf("other vault's time: %d", tm)
	}
}
