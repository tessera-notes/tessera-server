// Package housekeeping deletes what the server no longer needs: versions
// replaced longer ago than the retention period, blobs no change references,
// stale invites and expired sign-up codes. Deleted files have a retention
// period of their own, never shorter than that of live ones. It never
// deletes a file's newest version, a version replaced within its file's
// retention period, a deleted file's newest tombstone or its files row, or a
// blob younger than a day.
package housekeeping

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// KeyBlobDeletesPausedUntil is the settings key, in unix seconds, until which
// blob deletion is skipped, so a backup taken through the shared database
// finds every blob its copy references.
const KeyBlobDeletesPausedUntil = "blob_deletes_paused_until"

const (
	// batch is the most rows one transaction deletes, so syncing never
	// waits long.
	batch = 500
	// blobGrace protects an upload whose commit has not landed yet, even
	// from a slow client that uploads a large batch before committing it.
	blobGrace = 24 * time.Hour
	// openInviteGrace is how long an open invite is kept past its expiry.
	openInviteGrace = 7 * 24 * time.Hour
	// acceptedInviteGrace is how long an accepted invite waits for the
	// owner's add.
	acceptedInviteGrace = 30 * 24 * time.Hour
)

// Report says what one run removed.
type Report struct {
	// Versions counts change rows pruned from files that are not deleted.
	Versions int `json:"versions"`
	// Tombstones counts the rows pruned before such a tombstone.
	Tombstones  int   `json:"tombstones"`
	Blobs       int   `json:"blobs"`
	Invites     int   `json:"invites"`
	SignupCodes int   `json:"signupCodes"`
	BytesFreed  int64 `json:"bytesFreed"`
	// At is when the run started, in unix milliseconds.
	At int64 `json:"at"`
}

// mu keeps the daily run and an admin's "clean up now" from overlapping.
var mu sync.Mutex

// Run removes what the rules allow as of now and stores its report in the
// settings. Each phase deletes in transactions of at most 500 rows. A file
// that could not be removed from disk is reported as an error once every
// phase has run and the report is stored; a later run removes it.
func Run(ctx context.Context, st *store.Store, b blobs.Store, now time.Time, keep config.Periods) (Report, error) {
	if err := check(keep); err != nil {
		return Report{}, err
	}
	mu.Lock()
	defer mu.Unlock()
	r := Report{At: now.UnixMilli()}
	if err := pruneVersions(ctx, st.DB, now, keep, &r); err != nil {
		return r, err
	}
	diskErrs, err := pruneBlobs(ctx, st.DB, b, now, &r)
	if err != nil {
		return r, err
	}
	if err := pruneInvites(ctx, st.DB, now, &r); err != nil {
		return r, err
	}
	if err := pruneSignupCodes(ctx, st.DB, now, &r); err != nil {
		return r, err
	}
	if err := inTx(ctx, st.DB, admin.RecountOwned); err != nil {
		return r, err
	}
	j, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	if err := st.SetSetting(admin.KeyHousekeepingLast, string(j)); err != nil {
		return r, err
	}
	return r, errors.Join(diskErrs...)
}

func check(keep config.Periods) error {
	if keep.Versions <= 0 || keep.Deleted < keep.Versions {
		return fmt.Errorf("housekeeping: the retention periods must be positive, and that of deleted files no shorter (%s, %s)", keep.Versions, keep.Deleted)
	}
	return nil
}

// Preview says what a run would remove.
type Preview struct {
	// Versions counts the change rows a run would report as versions.
	Versions int `json:"versions"`
	// DeletedFiles counts the deleted files, past their retention period,
	// whose older versions would go, so they could no longer be restored.
	DeletedFiles int `json:"deletedFiles"`
	// Bytes is what the removed blobs take.
	Bytes int64 `json:"bytes"`
}

// MakePreview reports what a run as of now with these periods would remove.
// It selects rows and blobs as the run does, in a read-only transaction that
// is rolled back, and writes nothing.
func MakePreview(ctx context.Context, st *store.Store, now time.Time, keep config.Periods) (Preview, error) {
	var p Preview
	if err := check(keep); err != nil {
		return p, err
	}
	tx, err := st.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	// Counted in the database: there may be very many rows.
	if err := tx.QueryRow(`SELECT COUNT(*) FILTER (WHERE NOT expired),
			COUNT(DISTINCT CASE WHEN expired THEN vault_id || '/' || file_id END)
		FROM (`+versionQuery+`)`, versionArgs(now, keep, "", 0, noLimit)...).Scan(&p.Versions, &p.DeletedFiles); err != nil {
		return p, err
	}
	paused, err := blobsPaused(tx, now)
	if err != nil || paused {
		return p, err
	}
	// The run prunes rows first, so a blob only those rows name is unused by
	// the time it looks for blobs.
	args := append(blobArgs(now, "", ""), versionArgs(now, keep, "", 0, noLimit)...)
	err = tx.QueryRow(`SELECT COALESCE(SUM(size), 0) FROM (`+
		blobQuery(`AND (c.vault_id, c.seq) NOT IN (SELECT vault_id, seq FROM (`+versionQuery+`))`)+`)`,
		append(args, noLimit)...).Scan(&p.Bytes)
	return p, err
}

// Last returns the report of the latest run, nil when none ran.
func Last(st *store.Store) (*Report, error) {
	v, err := st.Setting(admin.KeyHousekeepingLast)
	if err != nil || v == "" {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal([]byte(v), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Loop runs housekeeping at once and then every interval until ctx ends.
func Loop(ctx context.Context, st *store.Store, b blobs.Store, periods func() (config.Periods, error), interval time.Duration, log *slog.Logger) {
	for {
		// Read before each run: an admin may have changed them.
		var r Report
		keep, err := periods()
		if err == nil {
			r, err = Run(ctx, st, b, time.Now(), keep)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Error("housekeeping failed", "err", err)
		} else {
			log.Info("housekeeping done", "versions", r.Versions, "tombstones", r.Tombstones, "blobs", r.Blobs,
				"invites", r.Invites, "signupCodes", r.SignupCodes, "bytesFreed", r.BytesFreed)
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// noLimit selects every row at once.
const noLimit = -1

// versionQuery selects the change rows that may be pruned, in (vault, seq)
// order after a given one: the row of file F with version v when F's row
// with version v+1, the one that directly replaced it, exists and every row
// of F up to v+1 is older than F's cutoff, so v was replaced before the
// retention period began. F's cutoff is that of deleted files when F's
// newest row is a deletion, else that of versions. A deleted F gives up no
// row at all until that deletion itself is older than the cutoff, however
// long ago its versions were replaced. The row of F's newest version, the one its files row names, is never selected, so a deleted file
// keeps its newest tombstone and its files row.
//
// Commit times never go back within a vault, so this is v+1's age. The
// rows below are asked too, for times stamped before that was so under a
// server clock that went back: v+1 was written after each of them in real
// time, so it is no older than the youngest. And as a row is never pruned
// while one below it must stay, none is left to be judged by a version
// beyond its direct successor. A row whose successor is gone (pruned under
// an earlier rule) has no known replacement time and stays.
//
// The last column says F is a deletion older than the deleted-files period,
// which of the deleted files are the only ones selected: all of F's older
// rows then go, by the same condition while commit times grow with
// versions.
const versionQuery = `SELECT c.vault_id, c.seq, c.file_id, t.deleted = 1 AND t.time < ? AS expired
	FROM changes c JOIN files f ON f.vault_id = c.vault_id AND f.file_id = c.file_id
		JOIN changes t ON t.vault_id = f.vault_id AND t.file_id = f.file_id AND t.version = f.version
	WHERE (c.vault_id, c.seq) > (?, ?)
		AND c.version < f.version
		AND (t.deleted = 0 OR t.time < ?)
		AND (SELECT n.time FROM changes n WHERE n.vault_id = c.vault_id AND n.file_id = c.file_id AND n.version = c.version + 1) < IIF(t.deleted, ?, ?)
		AND (SELECT MAX(p.time) FROM changes p WHERE p.vault_id = c.vault_id AND p.file_id = c.file_id AND p.version <= c.version + 1) < IIF(t.deleted, ?, ?)
	ORDER BY c.vault_id, c.seq LIMIT ?`

// versionArgs are the arguments of versionQuery.
func versionArgs(now time.Time, keep config.Periods, vault string, seq int64, limit int) []any {
	versions, deleted := now.Add(-keep.Versions).UnixMilli(), now.Add(-keep.Deleted).UnixMilli()
	return []any{deleted, vault, seq, deleted, deleted, versions, deleted, versions, limit}
}

type versionRow struct {
	vault string
	seq   int64
	file  string
	// expired: the file is deleted and past the deleted-files period.
	expired bool
}

// selectVersions is the one selection of prunable rows, for runs and
// previews.
func selectVersions(tx *sql.Tx, now time.Time, keep config.Periods, vault string, seq int64, limit int) ([]versionRow, error) {
	rows, err := tx.Query(versionQuery, versionArgs(now, keep, vault, seq, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []versionRow
	for rows.Next() {
		var x versionRow
		if err := rows.Scan(&x.vault, &x.seq, &x.file, &x.expired); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// pruneVersions deletes the rows versionQuery selects, a batch per
// transaction. Rows before an expired tombstone are counted as tombstone
// rows. Every row this deletes is older than its file's cutoff, so deleting
// one never makes a remaining row deletable, and no second pass is needed.
func pruneVersions(ctx context.Context, db *sql.DB, now time.Time, keep config.Periods, r *Report) error {
	vault, seq := "", int64(0)
	for {
		var found []versionRow
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			var err error
			if found, err = selectVersions(tx, now, keep, vault, seq, batch); err != nil {
				return err
			}
			for _, x := range found {
				if _, err := tx.Exec(`DELETE FROM changes WHERE vault_id = ? AND seq = ?`, x.vault, x.seq); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, x := range found {
			if x.expired {
				r.Tombstones++
			} else {
				r.Versions++
			}
		}
		if len(found) < batch {
			return nil
		}
		vault, seq = found[len(found)-1].vault, found[len(found)-1].seq
	}
}

// blobsPaused reports whether a backup has paused blob deletion.
func blobsPaused(tx *sql.Tx, now time.Time) (bool, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key = ?`, KeyBlobDeletesPausedUntil).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	until, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		// A pause that cannot be read is honoured rather than ignored.
		return true, nil
	}
	return until > now.Unix(), nil
}

type blobRow struct {
	vault, id string
	size      int64
}

// blobQuery is the one selection of unused blobs older than a day, for runs
// and previews, in (vault, id) order after a given one. Its arguments are
// blobArgs, those of ignore and the limit. ignore, a condition on the
// referencing change row c, leaves out references that would not count.
func blobQuery(ignore string) string {
	return `SELECT b.vault_id, b.id, b.size FROM blobs b
		WHERE (b.vault_id, b.id) > (?, ?) AND b.created < ?
			AND NOT EXISTS (SELECT 1 FROM changes c WHERE c.vault_id = b.vault_id AND c.content_blob_id = b.id ` + ignore + `)
		ORDER BY b.vault_id, b.id LIMIT ?`
}

func blobArgs(now time.Time, vault, id string) []any {
	return []any{vault, id, now.Add(-blobGrace).UnixMilli()}
}

func selectBlobs(tx *sql.Tx, now time.Time, vault, id string, limit int) ([]blobRow, error) {
	rows, err := tx.Query(blobQuery(""), append(blobArgs(now, vault, id), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []blobRow
	for rows.Next() {
		var x blobRow
		if err := rows.Scan(&x.vault, &x.id, &x.size); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// pruneBlobs deletes the blobs no change row references that are older than
// a day. Each batch deletes the rows and lowers the owners' counters in
// one transaction; the files are removed from disk after it commits. A
// crash in between leaves files without rows, which sweepFiles removes on a
// later run. Disk errors are returned apart from database errors.
func pruneBlobs(ctx context.Context, db *sql.DB, b blobs.Store, now time.Time, r *Report) ([]error, error) {
	var diskErrs []error
	vault, id := "", ""
	for {
		var found []blobRow
		paused := false
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			var err error
			if paused, err = blobsPaused(tx, now); err != nil || paused {
				return err
			}
			if found, err = selectBlobs(tx, now, vault, id, batch); err != nil {
				return err
			}
			for _, x := range found {
				if _, err := tx.Exec(`DELETE FROM blobs WHERE vault_id = ? AND id = ?`, x.vault, x.id); err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE users SET owned_bytes = MAX(owned_bytes - ?, 0) WHERE id = (SELECT owner_id FROM vaults WHERE id = ?)`, x.size, x.vault); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return diskErrs, err
		}
		if paused {
			return diskErrs, nil
		}
		for _, x := range found {
			r.Blobs++
			r.BytesFreed += x.size
			if err := b.Delete(x.vault, x.id); err != nil {
				diskErrs = append(diskErrs, fmt.Errorf("remove blob %s/%s: %w", x.vault, x.id, err))
			}
		}
		if len(found) < batch {
			break
		}
		vault, id = found[len(found)-1].vault, found[len(found)-1].id
	}
	errs, err := sweepFiles(ctx, db, b, now)
	return append(diskErrs, errs...), err
}

// File names a blob file on disk.
type File struct{ Vault, ID string }

// removeUnrecorded removes the files no blobs row names, inside one
// transaction, so no row can be recorded for one of them meanwhile; a file
// whose row exists is never removed. While a backup has paused blob
// deletion it removes nothing and reports paused.
func removeUnrecorded(ctx context.Context, db *sql.DB, b blobs.Store, files []File, now time.Time) (paused bool, diskErrs []error, err error) {
	err = inTx(ctx, db, func(tx *sql.Tx) error {
		if paused, err = blobsPaused(tx, now); err != nil || paused {
			return err
		}
		for _, f := range files {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM blobs WHERE vault_id = ? AND id = ?`, f.Vault, f.ID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				continue
			}
			if err := b.Delete(f.Vault, f.ID); err != nil {
				diskErrs = append(diskErrs, fmt.Errorf("remove file %s/%s: %w", f.Vault, f.ID, err))
			}
		}
		return nil
	})
	return paused, diskErrs, err
}

// RemoveFiles removes the files of blobs whose rows a committed transaction
// deleted, such as those of a deleted account's vaults, 500 per
// transaction as a sweep does. While a backup has paused blob deletion it
// leaves them, and the rest, to a later sweep (sweepFiles), and reports how
// many it left. Disk errors are returned apart from database errors.
func RemoveFiles(ctx context.Context, st *store.Store, b blobs.Store, files []File, now time.Time) (left int, diskErrs []error, err error) {
	for i := 0; i < len(files); i += batch {
		paused, errs, err := removeUnrecorded(ctx, st.DB, b, files[i:min(i+batch, len(files))], now)
		diskErrs = append(diskErrs, errs...)
		if err != nil || paused {
			return len(files) - i, diskErrs, err
		}
	}
	return 0, diskErrs, nil
}

// sweepFiles removes files on disk that have no blobs row and were last
// written more than a day ago: blobs whose row was deleted before a crash,
// and uploads that never finished. A younger file may be an upload about to
// record its row. Each batch is checked and removed by removeUnrecorded.
func sweepFiles(ctx context.Context, db *sql.DB, b blobs.Store, now time.Time) ([]error, error) {
	var diskErrs []error
	before := now.Add(-blobGrace)
	var pending []File
	stop := false
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		paused, errs, err := removeUnrecorded(ctx, db, b, pending, now)
		diskErrs = append(diskErrs, errs...)
		stop = paused
		pending = pending[:0]
		return err
	}
	err := b.Walk(func(vault, id string, _ int64, mod time.Time) error {
		if stop || !mod.Before(before) {
			return nil
		}
		pending = append(pending, File{vault, id})
		if len(pending) >= batch {
			return flush()
		}
		return nil
	})
	if err == nil && !stop {
		err = flush()
	}
	return diskErrs, err
}

// pruneInvites deletes open invites more than 7 days past their expiry, and
// accepted invites the owner did not add within 30 days of their acceptance
// together with the pending member and the envelopes it stored. An invite
// accepted before acceptance times were kept counts from its expiry, which
// is no earlier than its acceptance.
func pruneInvites(ctx context.Context, db *sql.DB, now time.Time, r *Report) error {
	openBefore := now.Add(-openInviteGrace).UnixMilli()
	for {
		var n int64
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			res, err := tx.Exec(`DELETE FROM invites WHERE id IN (SELECT id FROM invites WHERE status = 'open' AND expires_at < ? LIMIT ?)`, openBefore, batch)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		r.Invites += int(n)
		if n < batch {
			break
		}
	}
	type row struct {
		id, vault string
		user      sql.NullString
	}
	acceptedBefore := now.Add(-acceptedInviteGrace).UnixMilli()
	for {
		var found []row
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			rows, err := tx.Query(`SELECT id, vault_id, accepted_user FROM invites WHERE status = 'accepted' AND COALESCE(accepted_at, expires_at) < ? LIMIT ?`, acceptedBefore, batch)
			if err != nil {
				return err
			}
			for rows.Next() {
				var x row
				if err := rows.Scan(&x.id, &x.vault, &x.user); err != nil {
					rows.Close()
					return err
				}
				found = append(found, x)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, x := range found {
				if x.user.Valid {
					res, err := tx.Exec(`DELETE FROM members WHERE vault_id = ? AND user_id = ? AND status = 'pending'`, x.vault, x.user.String)
					if err != nil {
						return err
					}
					if m, err := res.RowsAffected(); err != nil {
						return err
					} else if m > 0 {
						if _, err := tx.Exec(`DELETE FROM envelopes WHERE vault_id = ? AND user_id = ?`, x.vault, x.user.String); err != nil {
							return err
						}
					}
				}
				if _, err := tx.Exec(`DELETE FROM invites WHERE id = ?`, x.id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		r.Invites += len(found)
		if len(found) < batch {
			return nil
		}
	}
}

// pruneSignupCodes deletes sign-up codes past their expiry, used or not.
func pruneSignupCodes(ctx context.Context, db *sql.DB, now time.Time, r *Report) error {
	for {
		var n int64
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			res, err := tx.Exec(`DELETE FROM signup_codes WHERE id IN (SELECT id FROM signup_codes WHERE expires_at < ? LIMIT ?)`, now.UnixMilli(), batch)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		r.SignupCodes += int(n)
		if n < batch {
			return nil
		}
	}
}
