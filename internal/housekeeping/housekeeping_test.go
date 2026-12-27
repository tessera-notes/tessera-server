package housekeeping

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/store"
	"github.com/tessera-notes/tessera-server/internal/vaults"
)

const (
	day       = 24 * time.Hour
	retention = 30 * day
)

type fixture struct {
	t     *testing.T
	st    *store.Store
	disk  *blobs.Disk
	dir   string
	now   time.Time
	owner string
	vault string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{t: t, st: st, disk: blobs.NewDisk(filepath.Join(dir, "blobs")), dir: filepath.Join(dir, "blobs"), now: time.Now()}
	f.owner = f.user()
	f.vault = ids.New()
	f.exec(`INSERT INTO vaults (id, owner_id, enc_name, created) VALUES (?,?,'bmFtZQ',?)`, f.vault, f.owner, f.ms(0))
	f.exec(`INSERT INTO members (vault_id, user_id, role, status) VALUES (?,?,'owner','active')`, f.vault, f.owner)
	f.exec(`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES (?,1,'{}','c2ln')`, f.vault)
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *fixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.st.DB.QueryRow(q, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// ms is the fixture's now minus ago, in milliseconds.
func (f *fixture) ms(ago time.Duration) int64 { return f.now.Add(-ago).UnixMilli() }

func (f *fixture) user() string {
	id := ids.New()
	f.exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created)
		VALUES (?,?,'s','{}','h','b','s','m','r','rh',?)`, id, id+"@example.com", f.ms(0))
	return id
}

// blob stores a blob of size bytes, created ago, on disk and in the table,
// counted against the owner as an upload would.
func (f *fixture) blob(size int, ago time.Duration) string {
	f.t.Helper()
	id := ids.New()
	if _, err := f.disk.Put(f.vault, id, bytes.NewReader(make([]byte, size)), 1<<20); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO blobs (vault_id, id, size, created) VALUES (?,?,?,?)`, f.vault, id, size, f.ms(ago))
	f.exec(`UPDATE users SET owned_bytes = owned_bytes + ? WHERE id = ?`, size, f.owner)
	return id
}

// change appends the next version of file, written ago, as a commit would.
func (f *fixture) change(file string, deleted bool, blob *string, ago time.Duration) (seq, version int64) {
	f.t.Helper()
	if err := f.st.DB.QueryRow(`SELECT COALESCE((SELECT version FROM files WHERE vault_id = ? AND file_id = ?), 0) + 1`, f.vault, file).Scan(&version); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.DB.QueryRow(`UPDATE vaults SET head_seq = head_seq + 1 WHERE id = ? RETURNING head_seq`, f.vault).Scan(&seq); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO changes (vault_id, seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, content_size, device_id, user_id, membership_version, signature, time)
		VALUES (?,?,?,?,?,1,?,'bWV0YQ',?,0,'dev',?,1,'c2ln',?)`, f.vault, seq, file, version, version-1, deleted, blob, f.owner, f.ms(ago))
	f.exec(`INSERT INTO files (vault_id, file_id, version) VALUES (?,?,?) ON CONFLICT(vault_id, file_id) DO UPDATE SET version = excluded.version`, f.vault, file, version)
	return seq, version
}

// versions lists the versions of file still stored.
func (f *fixture) versions(file string) []int64 {
	f.t.Helper()
	rows, err := f.st.DB.Query(`SELECT version FROM changes WHERE vault_id = ? AND file_id = ? ORDER BY version`, f.vault, file)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func (f *fixture) run(at time.Time) Report {
	f.t.Helper()
	r, err := Run(context.Background(), f.st, f.disk, at, config.Periods{Versions: retention, Deleted: retention})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) onDisk(id string) bool {
	_, err := os.Stat(filepath.Join(f.dir, f.vault, id))
	return err == nil
}

func (f *fixture) owned() int64 {
	f.t.Helper()
	var n int64
	if err := f.st.DB.QueryRow(`SELECT owned_bytes FROM users WHERE id = ?`, f.owner).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func same(a []int64, b ...int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPruneReplacedVersions(t *testing.T) {
	f := newFixture(t)
	// a: v1 replaced 31 days ago goes; v2 replaced 29 days ago stays,
	// though it was written 31 days ago.
	a := ids.New()
	f.change(a, false, nil, 60*day)
	f.change(a, false, nil, 31*day)
	f.change(a, false, nil, 29*day)
	// b: v1 written 60 days ago, replaced 29 days ago, stays.
	b := ids.New()
	f.change(b, false, nil, 60*day)
	f.change(b, false, nil, 29*day)
	// c: a single old version is the newest and stays.
	c := ids.New()
	f.change(c, false, nil, 400*day)
	// d: the newest stays however old it is.
	d := ids.New()
	f.change(d, false, nil, 100*day)
	f.change(d, false, nil, 90*day)
	// e: replaced exactly the retention period ago stays.
	e := ids.New()
	f.change(e, false, nil, 40*day)
	f.change(e, false, nil, retention)
	head := f.count(`SELECT head_seq FROM vaults WHERE id = ?`, f.vault)

	r := f.run(f.now)
	if r.Versions != 2 || r.Tombstones != 0 {
		t.Fatalf("report: %+v", r)
	}
	for _, w := range []struct {
		file string
		want []int64
	}{{a, []int64{2, 3}}, {b, []int64{1, 2}}, {c, []int64{1}}, {d, []int64{2}}, {e, []int64{1, 2}}} {
		if got := f.versions(w.file); !same(got, w.want...) {
			t.Fatalf("file %s: %v, want %v", w.file, got, w.want)
		}
	}
	// The change log's numbering and the files' versions are untouched.
	if n := f.count(`SELECT head_seq FROM vaults WHERE id = ?`, f.vault); n != head {
		t.Fatalf("head %d, want %d", n, head)
	}
	if n := f.count(`SELECT version FROM files WHERE vault_id = ? AND file_id = ?`, f.vault, d); n != 2 {
		t.Fatalf("files row of d: %d", n)
	}
	// Much later, every file keeps only its newest version, and a second
	// run finds nothing more.
	r = f.run(f.now.Add(365 * day))
	if r.Versions != 3 {
		t.Fatalf("later report: %+v", r)
	}
	for _, w := range []struct {
		file string
		want int64
	}{{a, 3}, {b, 2}, {c, 1}, {d, 2}, {e, 2}} {
		if got := f.versions(w.file); !same(got, w.want) {
			t.Fatalf("later file %s: %v", w.file, got)
		}
	}
	if r := f.run(f.now.Add(365 * day)); r.Versions != 0 {
		t.Fatalf("repeat: %+v", r)
	}
}

func TestPruneJudgesByNextVersion(t *testing.T) {
	f := newFixture(t)
	// a: v2 was stamped earlier than v1 by a clock step, so it was
	// written after v1 in real time, however old its stamp looks.
	a := ids.New()
	f.change(a, false, nil, 10*day)
	f.change(a, false, nil, 40*day)
	// b: v3 was stamped earlier than v2 by a clock step. Pruning v2 by
	// its successor's stamp would leave v1 to be judged by v3.
	b := ids.New()
	f.change(b, false, nil, 60*day)
	f.change(b, false, nil, 10*day)
	f.change(b, false, nil, 40*day)
	// c: v2 was pruned before this rule, while v1 was kept: nothing says
	// when v1 was replaced, so it stays.
	c := ids.New()
	f.change(c, false, nil, 100*day)
	f.change(c, false, nil, 95*day)
	f.change(c, false, nil, 90*day)
	f.change(c, false, nil, 80*day)
	f.exec(`DELETE FROM changes WHERE vault_id = ? AND file_id = ? AND version = 2`, f.vault, c)

	for i := 0; i < 2; i++ {
		f.run(f.now)
	}
	for _, w := range []struct {
		file string
		want []int64
	}{{a, []int64{1, 2}}, {b, []int64{1, 2, 3}}, {c, []int64{1, 4}}} {
		if got := f.versions(w.file); !same(got, w.want...) {
			t.Fatalf("file %s: %v, want %v", w.file, got, w.want)
		}
	}
	// Still kept the day before the newer stamp is old enough.
	f.run(f.now.Add(19 * day))
	if got := f.versions(b); !same(got, 1, 2, 3) {
		t.Fatalf("b after 19 days: %v", got)
	}
	if got := f.versions(a); !same(got, 1, 2) {
		t.Fatalf("a after 19 days: %v", got)
	}
	// Then both go.
	f.run(f.now.Add(21 * day))
	for _, w := range []struct {
		file string
		want []int64
	}{{a, []int64{2}}, {b, []int64{3}}, {c, []int64{1, 4}}} {
		if got := f.versions(w.file); !same(got, w.want...) {
			t.Fatalf("later file %s: %v, want %v", w.file, got, w.want)
		}
	}
}

func TestTombstoneKeptForever(t *testing.T) {
	f := newFixture(t)
	old := f.blob(100, 200*day)
	gone := ids.New()
	f.change(gone, false, &old, 200*day)
	f.change(gone, false, nil, 150*day)
	f.change(gone, true, nil, 100*day)
	// A fresh tombstone keeps what it replaced, so it can be restored.
	fresh := ids.New()
	f.change(fresh, false, nil, 10*day)
	f.change(fresh, true, nil, 5*day)
	// Deleted, re-created and deleted again: only the newest tombstone's
	// age counts, so every version stays.
	again := ids.New()
	f.change(again, false, nil, 300*day)
	f.change(again, true, nil, 250*day)
	f.change(again, false, nil, 20*day)
	f.change(again, true, nil, 10*day)

	r := f.run(f.now)
	if r.Tombstones != 2 || r.Versions != 0 || r.Blobs != 1 || r.BytesFreed != 100 {
		t.Fatalf("report: %+v", r)
	}
	if got := f.versions(gone); !same(got, 3) {
		t.Fatalf("gone: %v", got)
	}
	if got := f.versions(fresh); !same(got, 1, 2) {
		t.Fatalf("fresh: %v", got)
	}
	if got := f.versions(again); !same(got, 1, 2, 3, 4) {
		t.Fatalf("again: %v", got)
	}
	if f.onDisk(old) || f.count(`SELECT COUNT(*) FROM blobs WHERE id = ?`, old) != 0 || f.owned() != 0 {
		t.Fatalf("blob of the deleted file stayed")
	}
	// The deleted-files list hides tombstones older than the retention
	// period; the change log still has them.
	svc := vaults.New(f.st, f.disk, 1<<20, func() (int64, error) { return 0, nil }, func() (time.Duration, error) { return retention, nil })
	list, err := svc.Deleted(f.vault, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].FileID != fresh || list[1].FileID != again {
		t.Fatalf("deleted list: %+v", list)
	}
	// Nor does a longer period bring back one with nothing left to restore.
	svc = vaults.New(f.st, f.disk, 1<<20, func() (int64, error) { return 0, nil }, func() (time.Duration, error) { return 10 * 365 * day, nil })
	if list, err = svc.Deleted(f.vault, f.owner); err != nil || len(list) != 2 || list[0].FileID != fresh || list[1].FileID != again {
		t.Fatalf("deleted list with a longer period: %+v %v", list, err)
	}
	// Years later the tombstone and the files row are still there.
	for i := 0; i < 2; i++ {
		f.run(f.now.Add(10 * 365 * day))
	}
	if got := f.versions(gone); !same(got, 3) {
		t.Fatalf("gone later: %v", got)
	}
	if n := f.count(`SELECT COUNT(*) FROM changes WHERE vault_id = ? AND file_id = ? AND version = 3 AND deleted = 1`, f.vault, gone); n != 1 {
		t.Fatal("tombstone lost")
	}
	if n := f.count(`SELECT version FROM files WHERE vault_id = ? AND file_id = ?`, f.vault, gone); n != 3 {
		t.Fatalf("files row: %d", n)
	}
	// With every earlier version pruned, the list offers nothing.
	if list, err = svc.Deleted(f.vault, f.owner); err != nil || len(list) != 0 {
		t.Fatalf("deleted list with nothing left: %+v %v", list, err)
	}
}

func TestDeletedRetentionKeepsDeletedLonger(t *testing.T) {
	f := newFixture(t)
	keep := config.Periods{Versions: retention, Deleted: 90 * day}
	run := func(at time.Time) Report {
		t.Helper()
		r, err := Run(context.Background(), f.st, f.disk, at, keep)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	content := f.blob(100, 100*day)
	gone := ids.New()
	f.change(gone, false, &content, 100*day)
	f.change(gone, true, nil, 60*day)
	// A live file of the same age keeps only the version retention.
	live := ids.New()
	f.change(live, false, nil, 100*day)
	f.change(live, false, nil, 60*day)
	// Deleted and then re-created is live again.
	back := ids.New()
	f.change(back, false, nil, 100*day)
	f.change(back, true, nil, 80*day)
	f.change(back, false, nil, 60*day)

	r := run(f.now)
	if r.Versions != 3 || r.Tombstones != 0 || r.Blobs != 0 {
		t.Fatalf("report: %+v", r)
	}
	if got := f.versions(gone); !same(got, 1, 2) || !f.onDisk(content) {
		t.Fatalf("gone: %v", got)
	}
	if got := f.versions(live); !same(got, 2) {
		t.Fatalf("live: %v", got)
	}
	if got := f.versions(back); !same(got, 3) {
		t.Fatalf("back: %v", got)
	}
	// The tombstone turns 90 days old and is not yet older.
	if run(f.now.Add(30 * day)); !same(f.versions(gone), 1, 2) {
		t.Fatalf("at 90 days: %v", f.versions(gone))
	}
	r = run(f.now.Add(31 * day))
	if r.Tombstones != 1 || r.Versions != 0 || r.Blobs != 1 || r.BytesFreed != 100 {
		t.Fatalf("after 90 days: %+v", r)
	}
	if got := f.versions(gone); !same(got, 2) || f.onDisk(content) {
		t.Fatalf("gone after 90 days: %v", got)
	}
}

func TestRecentlyDeletedKeepsEveryVersion(t *testing.T) {
	f := newFixture(t)
	keep := config.Periods{Versions: retention, Deleted: 90 * day}
	first, second := f.blob(10, 200*day), f.blob(20, 100*day)
	file := ids.New()
	f.change(file, false, &first, 200*day)
	f.change(file, false, &second, 100*day)
	f.change(file, true, nil, day)

	p, err := MakePreview(context.Background(), f.st, f.now, keep)
	if err != nil || p != (Preview{}) {
		t.Fatalf("preview: %+v %v", p, err)
	}
	r, err := Run(context.Background(), f.st, f.disk, f.now, keep)
	if err != nil {
		t.Fatal(err)
	}
	if r.Versions != 0 || r.Tombstones != 0 || r.Blobs != 0 {
		t.Fatalf("report: %+v", r)
	}
	if got := f.versions(file); !same(got, 1, 2, 3) || !f.onDisk(first) || !f.onDisk(second) {
		t.Fatalf("versions: %v", got)
	}
	// Once the tombstone itself is past the period, the older rows go.
	if r, err = Run(context.Background(), f.st, f.disk, f.now.Add(90*day), keep); err != nil || r.Tombstones != 2 {
		t.Fatalf("later: %+v %v", r, err)
	}
	if got := f.versions(file); !same(got, 3) {
		t.Fatalf("later versions: %v", got)
	}
}

func TestPreviewMatchesTheRun(t *testing.T) {
	f := newFixture(t)
	keep := config.Periods{Versions: retention, Deleted: 90 * day}
	// More rows than one batch.
	for i := 0; i < 600; i++ {
		file := ids.New()
		f.change(file, false, nil, 100*day)
		f.change(file, false, nil, 90*day)
	}
	// A blob only pruned rows name, one a kept row names too, one already
	// unused, and one too young to go.
	freed, shared, unused := f.blob(1, 100*day), f.blob(2, 100*day), f.blob(4, 100*day)
	f.blob(8, time.Hour)
	a := ids.New()
	f.change(a, false, &freed, 100*day)
	f.change(a, false, &shared, 99*day)
	f.change(a, false, &shared, 98*day)
	gone := ids.New()
	f.change(gone, false, nil, 200*day)
	f.change(gone, false, nil, 150*day)
	f.change(gone, true, nil, 100*day)
	rows := f.count(`SELECT COUNT(*) FROM changes`)

	p, err := MakePreview(context.Background(), f.st, f.now, keep)
	if err != nil {
		t.Fatal(err)
	}
	if p != (Preview{Versions: 602, DeletedFiles: 1, Bytes: 5}) {
		t.Fatalf("preview: %+v", p)
	}
	if n := f.count(`SELECT COUNT(*) FROM changes`); n != rows || !f.onDisk(freed) || !f.onDisk(unused) || f.count(`SELECT COUNT(*) FROM blobs`) != 4 {
		t.Fatalf("the preview deleted something: %d rows of %d", n, rows)
	}
	r, err := Run(context.Background(), f.st, f.disk, f.now, keep)
	if err != nil {
		t.Fatal(err)
	}
	if r.Versions != p.Versions || r.Tombstones != 2 || r.BytesFreed != p.Bytes {
		t.Fatalf("run %+v, preview %+v", r, p)
	}
}

func TestHousekeepingKeepsFreshBlobs(t *testing.T) {
	f := newFixture(t)
	young := f.blob(10, 23*time.Hour)
	old := f.blob(20, 25*time.Hour)
	used := f.blob(40, 100*day)
	f.change(ids.New(), false, &used, 100*day)
	if f.owned() != 70 {
		t.Fatalf("owned before: %d", f.owned())
	}
	// A backup process pausing blob deletion through the database stops
	// it while the pause lies ahead.
	f.exec(`INSERT INTO settings (key, value) VALUES (?, ?)`, KeyBlobDeletesPausedUntil, f.now.Add(time.Minute).Unix())
	if r := f.run(f.now); r.Blobs != 0 || !f.onDisk(old) {
		t.Fatalf("paused: %+v", r)
	}
	f.exec(`UPDATE settings SET value = ? WHERE key = ?`, f.now.Add(-time.Second).Unix(), KeyBlobDeletesPausedUntil)

	r := f.run(f.now)
	if r.Blobs != 1 || r.BytesFreed != 20 {
		t.Fatalf("report: %+v", r)
	}
	if f.onDisk(old) || f.count(`SELECT COUNT(*) FROM blobs WHERE id = ?`, old) != 0 {
		t.Fatal("unused old blob stayed")
	}
	for _, id := range []string{young, used} {
		if !f.onDisk(id) || f.count(`SELECT COUNT(*) FROM blobs WHERE id = ?`, id) != 1 {
			t.Fatalf("blob %s removed", id)
		}
	}
	if f.owned() != 50 {
		t.Fatalf("owned after: %d", f.owned())
	}

	// A file on disk with no row (a crash between the row's deletion and
	// the file's) goes once older than a day; a younger one may be an
	// upload about to record its row. A file whose row exists never goes.
	orphanOld, orphanYoung := ids.New(), ids.New()
	for _, id := range []string{orphanOld, orphanYoung} {
		if _, err := f.disk.Put(f.vault, id, bytes.NewReader(make([]byte, 5)), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	past := f.now.Add(-25 * time.Hour)
	for _, id := range []string{orphanOld, used} {
		if err := os.Chtimes(filepath.Join(f.dir, f.vault, id), past, past); err != nil {
			t.Fatal(err)
		}
	}
	recent := f.now.Add(-23 * time.Hour)
	if err := os.Chtimes(filepath.Join(f.dir, f.vault, orphanYoung), recent, recent); err != nil {
		t.Fatal(err)
	}
	f.run(f.now)
	if f.onDisk(orphanOld) || !f.onDisk(orphanYoung) || !f.onDisk(used) || !f.onDisk(young) {
		t.Fatalf("sweep: old %v young %v used %v", f.onDisk(orphanOld), f.onDisk(orphanYoung), f.onDisk(used))
	}
	// Two hours later the young blob is over a day old and unused.
	r = f.run(f.now.Add(2 * time.Hour))
	if r.Blobs != 1 || f.onDisk(young) || !f.onDisk(used) || f.owned() != 40 {
		t.Fatalf("later: %+v owned %d", r, f.owned())
	}
}

func TestInvitePurge(t *testing.T) {
	f := newFixture(t)
	invite := func(status string, expiresAgo time.Duration, acceptedAt any, member string) string {
		id := ids.New()
		var user any
		if member != "" {
			user = member
		}
		f.exec(`INSERT INTO invites (id, vault_id, role, expires_at, sealed_keys, status, accepted_user, accepted_at, created) VALUES (?,?,'editor',?,'a2V5cw',?,?,?,?)`,
			id, f.vault, f.ms(expiresAgo), status, user, acceptedAt, f.ms(60*day))
		return id
	}
	pending := func() string {
		u := f.user()
		f.exec(`INSERT INTO members (vault_id, user_id, role, status) VALUES (?,?,'editor','pending')`, f.vault, u)
		f.exec(`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES (?,1,?,'c2VhbGVk')`, f.vault, u)
		return u
	}
	openOld := invite("open", 8*day, nil, "")
	openRecent := invite("open", 6*day, nil, "")
	openLive := invite("open", -day, nil, "")
	staleUser := pending()
	stale := invite("accepted", 20*day, f.ms(31*day), staleUser)
	recentUser := pending()
	recent := invite("accepted", 20*day, f.ms(29*day), recentUser)
	// An invite accepted before acceptance times were kept counts from its
	// expiry, which is later than its acceptance.
	legacyUser := pending()
	legacy := invite("accepted", 31*day, nil, legacyUser)
	legacyRecentUser := pending()
	legacyRecent := invite("accepted", 29*day, nil, legacyRecentUser)
	// Only a pending member goes with the invite.
	active := f.user()
	f.exec(`INSERT INTO members (vault_id, user_id, role, status) VALUES (?,?,'editor','active')`, f.vault, active)
	activeInvite := invite("accepted", 40*day, f.ms(40*day), active)

	codeOld, codeLive := ids.New(), ids.New()
	f.exec(`INSERT INTO signup_codes (id, code_hash, created, expires_at) VALUES (?,'h1',?,?)`, codeOld, f.ms(10*day), f.ms(time.Second))
	f.exec(`INSERT INTO signup_codes (id, code_hash, created, expires_at, used_by) VALUES (?,'h2',?,?,?)`, codeLive, f.ms(day), f.ms(-day), f.owner)

	r := f.run(f.now)
	if r.Invites != 4 || r.SignupCodes != 1 {
		t.Fatalf("report: %+v", r)
	}
	for _, id := range []string{openOld, stale, legacy, activeInvite} {
		if f.count(`SELECT COUNT(*) FROM invites WHERE id = ?`, id) != 0 {
			t.Fatalf("invite %s stayed", id)
		}
	}
	for _, id := range []string{openRecent, openLive, recent, legacyRecent} {
		if f.count(`SELECT COUNT(*) FROM invites WHERE id = ?`, id) != 1 {
			t.Fatalf("invite %s removed", id)
		}
	}
	member := func(u string) int {
		return f.count(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, f.vault, u) +
			f.count(`SELECT COUNT(*) FROM envelopes WHERE vault_id = ? AND user_id = ?`, f.vault, u)
	}
	for _, u := range []string{staleUser, legacyUser} {
		if member(u) != 0 {
			t.Fatalf("pending member %s stayed", u)
		}
	}
	for _, u := range []string{recentUser, legacyRecentUser} {
		if member(u) != 2 {
			t.Fatalf("pending member %s removed", u)
		}
	}
	if f.count(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, f.vault, active) != 1 {
		t.Fatal("active member removed")
	}
	if f.count(`SELECT COUNT(*) FROM signup_codes WHERE id = ?`, codeOld) != 0 || f.count(`SELECT COUNT(*) FROM signup_codes WHERE id = ?`, codeLive) != 1 {
		t.Fatal("sign-up codes")
	}
}

func TestBatchesCoverEveryRow(t *testing.T) {
	f := newFixture(t)
	// More rows than one batch, in two vaults.
	other := ids.New()
	f.exec(`INSERT INTO vaults (id, owner_id, enc_name, created) VALUES (?,?,'bmFtZQ',?)`, other, f.owner, f.ms(0))
	for _, v := range []string{f.vault, other} {
		f.vault = v
		for i := 0; i < 700; i++ {
			file := ids.New()
			f.change(file, false, nil, 100*day)
			f.change(file, false, nil, 90*day)
		}
	}
	r := f.run(f.now)
	if r.Versions != 1400 {
		t.Fatalf("report: %+v", r)
	}
	if n := f.count(`SELECT COUNT(*) FROM changes`); n != 1400 {
		t.Fatalf("rows left: %d", n)
	}
	if n := f.count(`SELECT COUNT(*) FROM changes WHERE version != 2`); n != 0 {
		t.Fatalf("older rows left: %d", n)
	}
}

func TestReportStoredAndRecount(t *testing.T) {
	f := newFixture(t)
	// A drifted counter is corrected at the end of a run.
	f.blob(30, 0)
	f.exec(`UPDATE users SET owned_bytes = 999 WHERE id = ?`, f.owner)
	r := f.run(f.now)
	if f.owned() != 30 {
		t.Fatalf("recount: %d", f.owned())
	}
	got, err := Last(f.st)
	if err != nil || got == nil || *got != r || r.At != f.now.UnixMilli() {
		t.Fatalf("last: %+v %v, ran %+v", got, err, r)
	}
	if _, err := Run(context.Background(), f.st, f.disk, f.now, config.Periods{}); err == nil {
		t.Fatal("a zero retention ran")
	}
	if _, err := Run(context.Background(), f.st, f.disk, f.now, config.Periods{Versions: retention, Deleted: day}); err == nil {
		t.Fatal("a deleted retention below the version retention ran")
	}
}
