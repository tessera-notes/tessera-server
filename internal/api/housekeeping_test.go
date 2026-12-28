package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
)

const dayMs = int64(24 * 60 * 60 * 1000)

// age moves every change and blob of the vault back by days.
func (s *testServer) age(vault string, days int64) {
	s.t.Helper()
	for _, q := range []string{`UPDATE changes SET time = time - ? WHERE vault_id = ?`, `UPDATE blobs SET created = created - ? WHERE vault_id = ?`} {
		if _, err := s.store.DB.Exec(q, days*dayMs, vault); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *testServer) housekeep() housekeeping.Report {
	s.t.Helper()
	r, err := housekeeping.Run(context.Background(), s.store, blobs.NewDisk(filepath.Join(s.dataDir, "blobs")), time.Now(), config.Periods{Versions: 30 * 24 * time.Hour, Deleted: 30 * 24 * time.Hour})
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

func (s *testServer) changesSince(a account, vault string, since int) ([]map[string]any, float64) {
	s.t.Helper()
	r := s.do("GET", "/vaults/"+vault+"/changes?since="+itoa(since), a.token, nil)
	if r.status != 200 {
		s.t.Fatalf("changes: %d %s", r.status, r.raw)
	}
	out := []map[string]any{}
	for _, x := range r.body["changes"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out, r.body["headSeq"].(float64)
}

func itoa(n int) string {
	b, _ := jsonMarshal(n)
	return b
}

func TestChangesSincePrunedSeq(t *testing.T) {
	s, a, v := setupVault(t)
	live, gone, single := b64(16), b64(16), b64(16)
	first := s.blob(a, v)
	s.commit(a, v, change(live, 0, first), change(gone, 0, s.blob(a, v)), change(single, 0, s.blob(a, v)))
	s.commit(a, v, change(live, 1, s.blob(a, v)))
	newest := s.blob(a, v)
	s.commit(a, v, change(live, 2, newest))
	del := change(gone, 1, nil)
	del["deleted"] = true
	s.commit(a, v, del)
	before, head := s.changesSince(a, v, 0)
	if len(before) != 6 || head != 6 {
		t.Fatalf("before: %d changes, head %v", len(before), head)
	}
	s.age(v, 100)

	r := s.housekeep()
	if r.Versions != 2 || r.Tombstones != 1 || r.Blobs != 3 {
		t.Fatalf("report: %+v", r)
	}
	// A device starting over, or one whose cursor lies before the pruned
	// rows, still gets every file's current state.
	for _, since := range []int{0, 1, 2, 3} {
		got, h := s.changesSince(a, v, since)
		if h != 6 {
			t.Fatalf("since %d: head %v", since, h)
		}
		want := map[string][2]any{live: {float64(3), false}, gone: {float64(2), true}, single: {float64(1), false}}
		for _, c := range got {
			w, ok := want[c["fileId"].(string)]
			if !ok || c["version"] != w[0] || c["deleted"] != w[1] {
				t.Fatalf("since %d: unexpected %v", since, c)
			}
			delete(want, c["fileId"].(string))
		}
		if since == 0 && len(want) != 0 {
			t.Fatalf("since 0: missing %v", want)
		}
	}
	got, _ := s.changesSince(a, v, 0)
	if len(got) != 3 || got[0]["fileId"] != single || got[1]["contentBlobId"] != newest || got[2]["fileId"] != gone {
		t.Fatalf("since 0: %v", got)
	}
	// The newest version's blob is still served; the pruned one's is not.
	if r := s.do("GET", "/vaults/"+v+"/blobs/"+newest, a.token, nil); r.status != 200 {
		t.Fatalf("newest blob: %d", r.status)
	}
	if r := s.do("GET", "/vaults/"+v+"/blobs/"+first, a.token, nil); r.status != 404 {
		t.Fatalf("pruned blob: %d", r.status)
	}
	// Stale commits from an old base answer as before, with the current
	// version, for a live file and a deleted one.
	for _, c := range []struct {
		file string
		base int
	}{{live, 1}, {live, 2}, {gone, 1}, {gone, 0}} {
		res := s.commit(a, v, change(c.file, c.base, nil))
		if res[0]["ok"] != false || res[0]["error"] != "stale" || res[0]["currentVersion"] == nil {
			t.Fatalf("base %d: %v", c.base, res)
		}
		want := 3.0
		if c.file == gone {
			want = 2
		}
		if res[0]["currentVersion"].(float64) != want {
			t.Fatalf("base %d: %v", c.base, res)
		}
	}
	// Writing on the current version works: re-creating the deleted file
	// continues its numbering.
	if res := s.commit(a, v, change(live, 3, nil), change(gone, 2, nil)); res[0]["ok"] != true || res[0]["version"].(float64) != 4 || res[1]["ok"] != true || res[1]["version"].(float64) != 3 {
		t.Fatalf("current base: %v", res)
	}
	// History shows only what is left.
	var list []map[string]any
	if r := s.do("GET", "/vaults/"+v+"/files/"+live+"/versions", a.token, nil); jsonUnmarshal(r.raw, &list) != nil || len(list) != 2 {
		t.Fatalf("versions: %s", r.raw)
	}
}

func TestTombstoneHiddenFromDeletedList(t *testing.T) {
	s, a, v := setupVault(t)
	old, older, recent := b64(16), b64(16), b64(16)
	s.commit(a, v, change(old, 0, nil), change(older, 0, nil), change(recent, 0, nil))
	del := func(file string) {
		t.Helper()
		d := change(file, 1, nil)
		d["deleted"] = true
		s.commit(a, v, d)
	}
	del(old)
	s.age(v, 40)
	del(older)
	s.age(v, 51)
	del(recent)
	// Deleted 91, 51 and 0 days ago: past the version retention of 30, the
	// list still offers what is younger than the deleted retention of 90.
	var list []map[string]any
	r := s.do("GET", "/vaults/"+v+"/deleted", a.token, nil)
	if err := jsonUnmarshal(r.raw, &list); err != nil || len(list) != 2 || list[0]["fileId"] != older || list[1]["fileId"] != recent {
		t.Fatalf("deleted: %s", r.raw)
	}
	// The hidden tombstone is still in the change log.
	got, _ := s.changesSince(a, v, 0)
	if len(got) != 6 {
		t.Fatalf("changes: %v", got)
	}
}

func TestInvitePurgeUsesAcceptTime(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	id := s.mustInvite(a, v, "editor")
	if r := s.acceptInvite(b, id); r.status != 204 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	var at int64
	if err := s.store.DB.QueryRow(`SELECT accepted_at FROM invites WHERE id = ?`, id).Scan(&at); err != nil || time.Since(time.UnixMilli(at)) > time.Minute {
		t.Fatalf("accepted_at: %d %v", at, err)
	}
	if r := s.housekeep(); r.Invites != 0 {
		t.Fatalf("fresh acceptance purged: %+v", r)
	}
	if _, err := s.store.DB.Exec(`UPDATE invites SET accepted_at = accepted_at - ? WHERE id = ?`, 31*dayMs, id); err != nil {
		t.Fatal(err)
	}
	if r := s.housekeep(); r.Invites != 1 {
		t.Fatalf("stale acceptance kept: %+v", r)
	}
	var n int
	if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, v, b.userID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("pending member stayed: %d %v", n, err)
	}
	if r := s.do("GET", "/vaults/"+v+"/keys", b.token, nil); r.status != 404 {
		t.Fatalf("former pending member reads keys: %d", r.status)
	}
}

func TestHousekeepingNow(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	f := b64(16)
	s.commit(a, v, change(f, 0, s.blob(a, v)))
	s.commit(a, v, change(f, 1, s.blob(a, v)))
	s.age(v, 40)
	if r := s.do("POST", "/admin/housekeeping", b.token, nil); r.status != 403 {
		t.Fatalf("non-admin: %d", r.status)
	}
	if r := s.do("GET", "/admin/stats", b.token, nil); r.status != 403 {
		t.Fatalf("non-admin stats: %d", r.status)
	}
	st := s.do("GET", "/admin/stats", a.token, nil)
	if st.status != 200 || st.body["lastHousekeeping"] != nil || st.body["blobs"].(float64) != 2 || st.body["storedBytes"].(float64) != 20 {
		t.Fatalf("stats before: %d %s", st.status, st.raw)
	}
	r := s.do("POST", "/admin/housekeeping", a.token, nil)
	if r.status != 200 || r.body["versions"].(float64) != 1 || r.body["blobs"].(float64) != 1 || r.body["bytesFreed"].(float64) != 10 || r.body["at"].(float64) == 0 {
		t.Fatalf("run: %d %s", r.status, r.raw)
	}
	for _, k := range []string{"tombstones", "invites", "signupCodes"} {
		if r.body[k].(float64) != 0 {
			t.Fatalf("%s: %s", k, r.raw)
		}
	}
	st = s.do("GET", "/admin/stats", a.token, nil)
	if st.status != 200 || st.body["users"].(float64) != 2 || st.body["vaults"].(float64) != 1 || st.body["blobs"].(float64) != 1 || st.body["storedBytes"].(float64) != 10 {
		t.Fatalf("stats after: %s", st.raw)
	}
	last := st.body["lastHousekeeping"].(map[string]any)
	for k, want := range r.body {
		if last[k] != want {
			t.Fatalf("lastHousekeeping %s: %v, want %v", k, last[k], want)
		}
	}
	if u := s.adminUsers(a)["a@example.com"]; u["ownedBytes"].(float64) != 10 {
		t.Fatalf("owned: %v", u)
	}
}

// adminHousekeeping asks h for a housekeeping run with the request context
// ctx, as the signed-up admin a.
func adminHousekeeping(h http.Handler, ctx context.Context, a account) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/v1/admin/housekeeping", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+a.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminHousekeepingOutlivesTheRequest(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	cfg := config.Defaults()
	cfg.DataDir = s.dataDir

	// The client gave up: the run still goes to its end.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	srv := newServer(cfg, s.store, newBlobs(cfg))
	if rec := adminHousekeeping(srv.handler(), gone, a); rec.Code != 200 {
		t.Fatalf("with the request gone: %d %s", rec.Code, rec.Body)
	}
	if last, err := housekeeping.Last(s.store); err != nil || last == nil {
		t.Fatalf("the run did not finish: %v %v", last, err)
	}

	// Stopping the server cancels it.
	if _, err := s.store.DB.Exec(`DELETE FROM settings WHERE key = ?`, admin.KeyHousekeepingLast); err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(context.Background())
	stop()
	srv = newServer(cfg, s.store, newBlobs(cfg))
	srv.life = life
	if rec := adminHousekeeping(srv.handler(), context.Background(), a); rec.Code == 200 {
		t.Fatalf("ran after the server stopped: %s", rec.Body)
	}
	if last, _ := housekeeping.Last(s.store); last != nil {
		t.Fatal("a cancelled run stored a report")
	}
}

func TestHousekeepingPreviewDeletesNothing(t *testing.T) {
	s, a, v := setupVault(t)
	b := s.signup("b@example.com")
	live, gone := b64(16), b64(16)
	old := s.blob(a, v)
	kept := s.blob(a, v)
	s.commit(a, v, change(live, 0, old), change(gone, 0, kept))
	s.commit(a, v, change(live, 1, s.blob(a, v)))
	del := change(gone, 1, nil)
	del["deleted"] = true
	s.commit(a, v, del)
	s.age(v, 40)

	preview := func(query string, versions, deleted, bytes float64) {
		t.Helper()
		r := s.do("GET", "/admin/housekeeping/preview"+query, a.token, nil)
		if r.status != 200 || len(r.body) != 3 || r.body["versions"] != versions || r.body["deletedFiles"] != deleted || r.body["bytes"] != bytes {
			t.Fatalf("preview %q: %d %s", query, r.status, r.raw)
		}
	}
	// The values in effect, then lower ones.
	preview("", 1, 0, 10)
	preview("?retentionDays=30&deletedRetentionDays=30", 1, 1, 20)
	preview("?deletedRetentionDays=39", 1, 1, 20)
	preview("?retentionDays=50", 0, 0, 0)
	preview("?retentionDays=91", 0, 0, 0)
	for _, q := range []string{"?retentionDays=0", "?retentionDays=x", "?deletedRetentionDays=36501", "?retentionDays=50&deletedRetentionDays=40"} {
		if r := s.do("GET", "/admin/housekeeping/preview"+q, a.token, nil); r.status != 400 {
			t.Fatalf("%s: %d %s", q, r.status, r.raw)
		}
	}
	if r := s.do("GET", "/admin/housekeeping/preview", b.token, nil); r.status != 403 {
		t.Fatalf("non-admin: %d %s", r.status, r.raw)
	}
	if got, _ := s.changesSince(a, v, 0); len(got) != 4 {
		t.Fatalf("changes after previews: %v", got)
	}
	for _, id := range []string{old, kept} {
		if r := s.do("GET", "/vaults/"+v+"/blobs/"+id, a.token, nil); r.status != 200 {
			t.Fatalf("blob after previews: %d", r.status)
		}
	}
	if st := s.do("GET", "/admin/stats", a.token, nil); st.body["blobs"] != 3.0 || st.body["lastHousekeeping"] != nil {
		t.Fatalf("stats after previews: %s", st.raw)
	}
}
