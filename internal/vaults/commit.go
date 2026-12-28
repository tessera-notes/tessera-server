package vaults

import (
	"context"
	"database/sql"
	"errors"

	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// MaxBatch is the most changes one commit request may carry.
const MaxBatch = 500

// ChangeInput is one item of POST /commit.
type ChangeInput struct {
	FileID            string  `json:"fileId"`
	BaseVersion       int64   `json:"baseVersion"`
	Epoch             int64   `json:"epoch"`
	Deleted           bool    `json:"deleted"`
	Meta              string  `json:"meta"`
	ContentBlobID     *string `json:"contentBlobId"`
	MembershipVersion int64   `json:"membershipVersion"`
	Signature         string  `json:"signature"`
}

// Result is the outcome of one item.
type Result struct {
	FileID         string `json:"fileId"`
	OK             bool   `json:"ok"`
	Seq            int64  `json:"seq,omitempty"`
	Version        int64  `json:"version,omitempty"`
	CurrentVersion *int64 `json:"currentVersion,omitempty"`
	Error          string `json:"error,omitempty"`
}

func (c ChangeInput) valid() bool {
	return ids.Valid(c.FileID) && c.BaseVersion >= 0 && c.Epoch >= 1 && c.MembershipVersion >= 1 &&
		isB64(c.Meta, 0) && len(c.Meta) <= 64*1024 && isB64(c.Signature, 64) &&
		(c.ContentBlobID == nil || ids.Valid(*c.ContentBlobID))
}

// Commit applies each change on its own, in order. Accepted changes are
// returned with their seq; published lists (vault, seq) to announce.
func (s *Service) Commit(ctx context.Context, vaultID, userID, deviceID string, changes []ChangeInput) ([]Result, int64, error) {
	role, status, err := s.Access(vaultID, userID)
	if err != nil {
		return nil, 0, err
	}
	if len(changes) == 0 || len(changes) > MaxBatch {
		return nil, 0, ErrBadRequest
	}
	for _, c := range changes {
		if !c.valid() {
			return nil, 0, ErrBadRequest
		}
	}
	results := make([]Result, 0, len(changes))
	var head int64
	for _, c := range changes {
		if !mayWrite(role, status) {
			results = append(results, Result{FileID: c.FileID, Error: "forbidden"})
			continue
		}
		r, seq, err := s.commitOne(ctx, vaultID, userID, deviceID, c)
		if err != nil {
			return nil, 0, err
		}
		if seq > head {
			head = seq
		}
		results = append(results, r)
	}
	return results, head, nil
}

func (s *Service) commitOne(ctx context.Context, vaultID, userID, deviceID string, c ChangeInput) (Result, int64, error) {
	res := Result{FileID: c.FileID}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return res, 0, err
	}
	defer tx.Rollback()
	// A removal or demotion may have landed since Commit checked access.
	if ok, err := mayWriteTx(tx, vaultID, userID); err != nil {
		return res, 0, err
	} else if !ok {
		res.Error = "forbidden"
		return res, 0, nil
	}
	var current int64
	err = tx.QueryRow(`SELECT version FROM files WHERE vault_id = ? AND file_id = ?`, vaultID, c.FileID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return res, 0, err
	}
	if c.BaseVersion != current {
		res.Error, res.CurrentVersion = "stale", &current
		return res, 0, nil
	}
	var size int64
	if c.ContentBlobID != nil {
		err := tx.QueryRow(`SELECT size FROM blobs WHERE vault_id = ? AND id = ?`, vaultID, *c.ContentBlobID).Scan(&size)
		if errors.Is(err, sql.ErrNoRows) {
			res.Error = "missing_blob"
			return res, 0, nil
		}
		if err != nil {
			return res, 0, err
		}
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM epochs WHERE vault_id = ? AND epoch = ?`, vaultID, c.Epoch).Scan(&n); err != nil {
		return res, 0, err
	}
	if n == 0 {
		res.Error = "bad_epoch"
		return res, 0, nil
	}
	// After a rotation, writes under an older key would stay readable to
	// whoever was removed; the writer must reload its keys first.
	var newest int64
	if err := tx.QueryRow(`SELECT MAX(epoch) FROM epochs WHERE vault_id = ?`, vaultID).Scan(&newest); err != nil {
		return res, 0, err
	}
	if c.Epoch < newest {
		res.Error = "stale_epoch"
		return res, 0, nil
	}
	var seq int64
	if err := tx.QueryRow(`UPDATE vaults SET head_seq = head_seq + 1 WHERE id = ? RETURNING head_seq`, vaultID).Scan(&seq); err != nil {
		return res, 0, err
	}
	// Change times never go back within a vault, also when the server's
	// clock does, so a version's successor is never stamped before it.
	var latest int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(time), 0) FROM changes WHERE vault_id = ?`, vaultID).Scan(&latest); err != nil {
		return res, 0, err
	}
	at := max(store.Now(), latest)
	version := current + 1
	if _, err := tx.Exec(`INSERT INTO changes (vault_id, seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, content_size, device_id, user_id, membership_version, signature, time) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		vaultID, seq, c.FileID, version, c.BaseVersion, c.Epoch, c.Deleted, c.Meta, c.ContentBlobID, size, deviceID, userID, c.MembershipVersion, c.Signature, at); err != nil {
		return res, 0, err
	}
	if _, err := tx.Exec(`INSERT INTO files (vault_id, file_id, version) VALUES (?,?,?) ON CONFLICT(vault_id, file_id) DO UPDATE SET version = excluded.version`, vaultID, c.FileID, version); err != nil {
		return res, 0, err
	}
	if err := tx.Commit(); err != nil {
		return res, 0, err
	}
	res.OK, res.Seq, res.Version = true, seq, version
	return res, seq, nil
}

// Change is one entry of GET /changes.
type Change struct {
	Seq               int64   `json:"seq"`
	FileID            string  `json:"fileId"`
	Version           int64   `json:"version"`
	BaseVersion       int64   `json:"baseVersion"`
	Epoch             int64   `json:"epoch"`
	Deleted           bool    `json:"deleted"`
	Meta              string  `json:"meta"`
	ContentBlobID     *string `json:"contentBlobId"`
	ContentSize       int64   `json:"contentSize"`
	DeviceID          string  `json:"deviceId"`
	UserID            string  `json:"userId"`
	MembershipVersion int64   `json:"membershipVersion"`
	Signature         string  `json:"signature"`
	Time              int64   `json:"time"`
}

// ChangesPage is the answer of GET /changes.
type ChangesPage struct {
	Changes []Change `json:"changes"`
	HeadSeq int64    `json:"headSeq"`
	// Generation is the server generation, replaced by each restore.
	Generation string `json:"generation"`
	// RestoredHead is the vault's head seq when the server was last
	// restored, nil when the vault has no record of that restore.
	RestoredHead *int64 `json:"restoredHead,omitempty"`
	// Restores lists, oldest first, every restore after the generation
	// the client named, or every restore when the server does not know it.
	Restores []Restore `json:"restores"`
}

// Restore is one restore of the server from a backup.
type Restore struct {
	// Generation is the generation the restore started.
	Generation string `json:"generation"`
	// RestoredHead is the vault's head seq at the restore, nil when the
	// vault did not exist then.
	RestoredHead *int64 `json:"restoredHead,omitempty"`
}

// Changes returns up to limit changes after since, the vault's head seq and
// the restore details, with the restores after sinceGeneration.
func (s *Service) Changes(vaultID, userID string, since int64, limit int, sinceGeneration string) (ChangesPage, error) {
	if _, err := s.Role(vaultID, userID); err != nil {
		return ChangesPage{}, err
	}
	if since < 0 || limit < 1 {
		return ChangesPage{}, ErrBadRequest
	}
	if limit > 500 {
		limit = 500
	}
	var page ChangesPage
	var restored sql.NullInt64
	if err := s.st.DB.QueryRow(`SELECT v.head_seq, COALESCE((SELECT value FROM settings WHERE key = ?), ''),
			(SELECT h.head_seq FROM restore_heads h WHERE h.vault_id = v.id AND h.restore_seq = (SELECT MAX(seq) FROM restores))
		FROM vaults v WHERE v.id = ?`,
		store.KeyGeneration, vaultID).Scan(&page.HeadSeq, &page.Generation, &restored); err != nil {
		return ChangesPage{}, err
	}
	if restored.Valid {
		page.RestoredHead = &restored.Int64
	}
	restores, err := s.st.DB.Query(`SELECT r.generation, h.head_seq FROM restores r LEFT JOIN restore_heads h ON h.restore_seq = r.seq AND h.vault_id = ?
		WHERE r.seq > COALESCE((SELECT MAX(seq) FROM restores WHERE generation = ?), 0) ORDER BY r.seq`, vaultID, sinceGeneration)
	if err != nil {
		return ChangesPage{}, err
	}
	defer restores.Close()
	page.Restores = []Restore{}
	for restores.Next() {
		var r Restore
		var head sql.NullInt64
		if err := restores.Scan(&r.Generation, &head); err != nil {
			return ChangesPage{}, err
		}
		if head.Valid {
			r.RestoredHead = &head.Int64
		}
		page.Restores = append(page.Restores, r)
	}
	if err := restores.Err(); err != nil {
		return ChangesPage{}, err
	}
	restores.Close()
	rows, err := s.st.DB.Query(`SELECT seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, content_size, device_id, user_id, membership_version, signature, time FROM changes WHERE vault_id = ? AND seq > ? ORDER BY seq LIMIT ?`, vaultID, since, limit)
	if err != nil {
		return ChangesPage{}, err
	}
	defer rows.Close()
	page.Changes = []Change{}
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Seq, &c.FileID, &c.Version, &c.BaseVersion, &c.Epoch, &c.Deleted, &c.Meta, &c.ContentBlobID, &c.ContentSize, &c.DeviceID, &c.UserID, &c.MembershipVersion, &c.Signature, &c.Time); err != nil {
			return ChangesPage{}, err
		}
		page.Changes = append(page.Changes, c)
	}
	return page, rows.Err()
}

// MemberVaults filters vault ids to those the user belongs to.
func (s *Service) MemberVaults(userID string, vaultIDs []string) []string {
	out := []string{}
	for _, v := range vaultIDs {
		if _, err := s.Role(v, userID); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// Versions returns every change row of one file, oldest first. Any member,
// pending ones included, may read it. An unknown file gives an empty list.
func (s *Service) Versions(vaultID, userID, fileID string) ([]Change, error) {
	if _, err := s.Role(vaultID, userID); err != nil {
		return nil, err
	}
	if !ids.Valid(fileID) {
		return nil, ErrBadRequest
	}
	rows, err := s.st.DB.Query(`SELECT seq, file_id, version, base_version, epoch, deleted, meta, content_blob_id, content_size, device_id, user_id, membership_version, signature, time FROM changes WHERE vault_id = ? AND file_id = ? ORDER BY version, seq`, vaultID, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Seq, &c.FileID, &c.Version, &c.BaseVersion, &c.Epoch, &c.Deleted, &c.Meta, &c.ContentBlobID, &c.ContentSize, &c.DeviceID, &c.UserID, &c.MembershipVersion, &c.Signature, &c.Time); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeletedFile is one entry of GET /deleted.
type DeletedFile struct {
	FileID  string `json:"fileId"`
	Version int64  `json:"version"`
	Seq     int64  `json:"seq"`
}

// Deleted lists the files whose current version is a deletion younger than
// the deleted-files retention period, with the seq of the deleting change,
// ordered by seq. Older tombstones stay in the change log, but housekeeping
// may have pruned what they replaced, so they are not offered for restoring.
// Nor is one with no earlier content left, as after the period was raised.
func (s *Service) Deleted(vaultID, userID string) ([]DeletedFile, error) {
	if _, err := s.Role(vaultID, userID); err != nil {
		return nil, err
	}
	keep, err := s.deletedRetention()
	if err != nil {
		return nil, err
	}
	var since int64
	if keep > 0 {
		since = store.Now() - keep.Milliseconds()
	}
	rows, err := s.st.DB.Query(`SELECT f.file_id, f.version, c.seq FROM files f JOIN changes c ON c.vault_id = f.vault_id AND c.file_id = f.file_id AND c.version = f.version WHERE f.vault_id = ? AND c.deleted = 1 AND c.time >= ?
			AND EXISTS (SELECT 1 FROM changes p WHERE p.vault_id = f.vault_id AND p.file_id = f.file_id AND p.version < f.version AND p.deleted = 0)
		ORDER BY c.seq`, vaultID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeletedFile{}
	for rows.Next() {
		var d DeletedFile
		if err := rows.Scan(&d.FileID, &d.Version, &d.Seq); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
