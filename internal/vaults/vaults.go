// Package vaults stores vaults, their signed key records, blobs and the
// change log. The server stores records and ciphertext as given; it does not
// interpret or verify them (clients do).
package vaults

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// Errors returned to the API layer.
var (
	ErrNotFound   = errors.New("not_found")
	ErrExists     = errors.New("exists")
	ErrBadRequest = errors.New("bad_request")
	ErrForbidden  = errors.New("forbidden")
	ErrTooLarge   = errors.New("too_large")
	// ErrQuotaExceeded: the blob would take the vault owner over quota.
	ErrQuotaExceeded = errors.New("quota_exceeded")
)

// Signed is a record with its signature.
type Signed struct {
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// CreateInput is the body of POST /vaults.
type CreateInput struct {
	ID         string `json:"id"`
	EncName    string `json:"encName"`
	Membership Signed `json:"membership"`
	Epoch      Signed `json:"epoch"`
	Envelope   string `json:"envelope"`
}

// Service implements vault operations.
type Service struct {
	st      *store.Store
	blobs   blobs.Store
	maxBlob int64
	// defaultQuotaMB is the quota of owners without their own.
	defaultQuotaMB func() (int64, error)
	// deletedRetention gives how long deleted files are kept; the
	// deleted-files list shows only tombstones younger than it.
	deletedRetention func() (time.Duration, error)
	// betweenKeyReads, when set by a test, runs in the middle of Keys.
	betweenKeyReads func()
}

// New creates the service; maxBlob is the per-file limit in bytes,
// defaultQuotaMB gives the default storage quota, 0 meaning unlimited, and
// deletedRetention how long housekeeping keeps deleted files.
func New(st *store.Store, b blobs.Store, maxBlob int64, defaultQuotaMB func() (int64, error), deletedRetention func() (time.Duration, error)) *Service {
	return &Service{st: st, blobs: b, maxBlob: maxBlob, defaultQuotaMB: defaultQuotaMB, deletedRetention: deletedRetention}
}

func isB64(s string, n int) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && (n == 0 && len(b) > 0 || n > 0 && len(b) == n)
}

// Role returns the caller's role in a vault, or ErrNotFound for non-members.
func (s *Service) Role(vaultID, userID string) (string, error) {
	var role string
	err := s.st.DB.QueryRow(`SELECT role FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return role, err
}

// Access returns the caller's role and status ("active" or "pending") in a
// vault, or ErrNotFound for non-members.
func (s *Service) Access(vaultID, userID string) (role, status string, err error) {
	err = s.st.DB.QueryRow(`SELECT role, status FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return role, status, err
}

// mayWrite reports whether a member may upload and commit: owners and
// editors, once active.
func mayWrite(role, status string) bool { return status == "active" && CanWrite(role) }

// mayWriteTx is mayWrite for the caller's current row, read inside tx.
func mayWriteTx(tx *sql.Tx, vaultID, userID string) (bool, error) {
	var role, status string
	err := tx.QueryRow(`SELECT role, status FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && mayWrite(role, status), err
}

// CanWrite reports whether a role may upload and commit.
func CanWrite(role string) bool { return role == "owner" || role == "editor" }

// Create stores a new vault with its genesis membership record, first epoch
// and the creator's envelope; the creator becomes the owner.
func (s *Service) Create(ctx context.Context, userID string, in CreateInput) error {
	var m struct {
		VaultID      string  `json:"vaultId"`
		Version      int     `json:"version"`
		Op           string  `json:"op"`
		UserID       string  `json:"userId"`
		Role         string  `json:"role"`
		Prev         *string `json:"prev"`
		NextSignHash string  `json:"nextSignHash"`
	}
	var e struct {
		VaultID string `json:"vaultId"`
		Epoch   int    `json:"epoch"`
	}
	if !ids.Valid(in.ID) || !isB64(in.EncName, 0) || !isB64(in.Envelope, 0) ||
		!isB64(in.Membership.Signature, 64) || !isB64(in.Epoch.Signature, 64) ||
		json.Unmarshal(in.Membership.Record, &m) != nil || json.Unmarshal(in.Epoch.Record, &e) != nil ||
		m.VaultID != in.ID || m.Version != 1 || m.Op != "create" || m.UserID != userID || m.Role != "owner" || m.Prev != nil ||
		e.VaultID != in.ID || e.Epoch != 1 {
		return ErrBadRequest
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM vaults WHERE id = ?`, in.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	// The genesis commits to the creator's registered next key, if any.
	reg, err := registeredKeys(tx, userID)
	if err != nil {
		return err
	}
	if m.NextSignHash != reg.next {
		return ErrBadRequest
	}
	now := store.Now()
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES (?,?,?,0,?)`, []any{in.ID, userID, in.EncName, now}},
		{`INSERT INTO members (vault_id, user_id, role) VALUES (?,?,'owner')`, []any{in.ID, userID}},
		{`INSERT INTO membership (vault_id, version, record, signature) VALUES (?,1,?,?)`, []any{in.ID, string(in.Membership.Record), in.Membership.Signature}},
		{`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES (?,1,?,?)`, []any{in.ID, string(in.Epoch.Record), in.Epoch.Signature}},
		{`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES (?,1,?,?)`, []any{in.ID, userID, in.Envelope}},
	}
	for _, st := range stmts {
		if _, err := tx.Exec(st.q, st.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Summary is one entry of GET /vaults.
type Summary struct {
	ID      string `json:"id"`
	EncName string `json:"encName"`
	Role    string `json:"role"`
	Status  string `json:"status"`
	HeadSeq int64  `json:"headSeq"`
}

// List returns the vaults the user is a member of.
func (s *Service) List(userID string) ([]Summary, error) {
	rows, err := s.st.DB.Query(`SELECT v.id, v.enc_name, m.role, m.status, v.head_seq FROM vaults v JOIN members m ON m.vault_id = v.id WHERE m.user_id = ? ORDER BY v.created`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Summary{}
	for rows.Next() {
		var v Summary
		if err := rows.Scan(&v.ID, &v.EncName, &v.Role, &v.Status, &v.HeadSeq); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// VersionedRecord is a membership record in GET /keys.
type VersionedRecord struct {
	Version   int             `json:"version"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// EpochRecord is an epoch record in GET /keys.
type EpochRecord struct {
	Epoch     int             `json:"epoch"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// Envelope is a sealed epoch key for the caller.
type Envelope struct {
	Epoch  int    `json:"epoch"`
	Sealed string `json:"sealed"`
}

// Keys is the body of GET /keys.
type Keys struct {
	Membership []VersionedRecord `json:"membership"`
	Epochs     []EpochRecord     `json:"epochs"`
	Envelopes  []Envelope        `json:"envelopes"`
	Grants     []GrantRecord     `json:"grants"`
}

// GrantRecord is a grant in GET /keys.
type GrantRecord struct {
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// Keys returns the membership chain, epochs and the caller's envelopes and
// grants. Everything, the membership check included, is read in one
// transaction: a rotation landing between separate reads would give a reply
// with an envelope for an epoch it does not list.
func (s *Service) Keys(vaultID, userID string) (Keys, error) {
	tx, err := s.st.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return Keys{}, err
	}
	defer tx.Rollback()
	var member int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&member); err != nil {
		return Keys{}, err
	}
	if member == 0 {
		return Keys{}, ErrNotFound
	}
	k := Keys{Membership: []VersionedRecord{}, Epochs: []EpochRecord{}, Envelopes: []Envelope{}, Grants: []GrantRecord{}}
	err = eachRow(tx, func(rows *sql.Rows) error {
		var r VersionedRecord
		var rec string
		if err := rows.Scan(&r.Version, &rec, &r.Signature); err != nil {
			return err
		}
		r.Record = json.RawMessage(rec)
		k.Membership = append(k.Membership, r)
		return nil
	}, `SELECT version, record, signature FROM membership WHERE vault_id = ? ORDER BY version`, vaultID)
	if err != nil {
		return k, err
	}
	err = eachRow(tx, func(rows *sql.Rows) error {
		var r EpochRecord
		var rec string
		if err := rows.Scan(&r.Epoch, &rec, &r.Signature); err != nil {
			return err
		}
		r.Record = json.RawMessage(rec)
		k.Epochs = append(k.Epochs, r)
		return nil
	}, `SELECT epoch, record, signature FROM epochs WHERE vault_id = ? ORDER BY epoch`, vaultID)
	if err != nil {
		return k, err
	}
	if s.betweenKeyReads != nil {
		s.betweenKeyReads()
	}
	err = eachRow(tx, func(rows *sql.Rows) error {
		var e Envelope
		if err := rows.Scan(&e.Epoch, &e.Sealed); err != nil {
			return err
		}
		k.Envelopes = append(k.Envelopes, e)
		return nil
	}, `SELECT epoch, sealed FROM envelopes WHERE vault_id = ? AND user_id = ? ORDER BY epoch`, vaultID, userID)
	if err != nil {
		return k, err
	}
	err = eachRow(tx, func(rows *sql.Rows) error {
		var g GrantRecord
		var rec string
		if err := rows.Scan(&rec, &g.Signature); err != nil {
			return err
		}
		g.Record = json.RawMessage(rec)
		k.Grants = append(k.Grants, g)
		return nil
	}, `SELECT record, signature FROM grants WHERE vault_id = ? AND user_id = ?`, vaultID, userID)
	return k, err
}

// eachRow calls fn for every row of a query made inside tx.
func eachRow(tx *sql.Tx, fn func(*sql.Rows) error, query string, args ...any) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// PutBlob stores an encrypted blob for a writing member. length is the
// declared size of r, or -1 when unknown.
func (s *Service) PutBlob(vaultID, userID, blobID string, r io.Reader, length int64) (int64, error) {
	role, status, err := s.Access(vaultID, userID)
	if err != nil {
		return 0, err
	}
	if !ids.Valid(blobID) {
		return 0, ErrBadRequest
	}
	if !mayWrite(role, status) {
		return 0, ErrForbidden
	}
	var n int
	if err := s.st.DB.QueryRow(`SELECT COUNT(*) FROM blobs WHERE vault_id = ? AND id = ?`, vaultID, blobID).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, ErrExists
	}
	def, err := s.defaultQuotaMB()
	if err != nil {
		return 0, err
	}
	// Refuse what cannot fit before writing it. A length over the per-file
	// limit is left to Put, so that it is answered as too large.
	started, err := vaultQuota(s.st.DB, vaultID, def)
	if err != nil {
		return 0, err
	}
	if length <= s.maxBlob && !started.fits(max(length, 0)) {
		return 0, ErrQuotaExceeded
	}
	size, err := s.blobs.Put(vaultID, blobID, r, s.maxBlob)
	switch {
	case errors.Is(err, blobs.ErrTooLarge):
		return 0, ErrTooLarge
	case errors.Is(err, blobs.ErrExists):
		return 0, ErrExists
	case err != nil:
		return 0, err
	}
	// The upload took time; check again that the caller may still write and
	// that the blob still fits.
	if err := s.recordBlob(vaultID, userID, blobID, size, def, started); err != nil {
		_ = s.blobs.Delete(vaultID, blobID)
		return 0, err
	}
	return size, nil
}

// OpenBlob returns a blob's bytes to any member.
func (s *Service) OpenBlob(vaultID, userID, blobID string) (io.ReadCloser, error) {
	if _, err := s.Role(vaultID, userID); err != nil {
		return nil, err
	}
	if !ids.Valid(blobID) {
		return nil, ErrBadRequest
	}
	rc, err := s.blobs.Open(vaultID, blobID)
	if errors.Is(err, blobs.ErrNotFound) {
		return nil, ErrNotFound
	}
	return rc, err
}

// quota is the storage quota of a vault's owner, which applies whoever
// uploads.
type quota struct {
	owner string
	// owned is the owner's bytes, mb the effective quota, 0 unlimited.
	owned, mb int64
}

func (q quota) fits(size int64) bool { return q.mb == 0 || q.owned+size <= q.mb<<20 }

// vaultQuota reads the quota of the vault's owner from a database or a
// transaction.
func vaultQuota(db interface {
	QueryRow(string, ...any) *sql.Row
}, vaultID string, defaultQuotaMB int64) (quota, error) {
	var q quota
	var own sql.NullInt64
	err := db.QueryRow(`SELECT u.id, u.owned_bytes, u.quota_mb FROM vaults v JOIN users u ON u.id = v.owner_id WHERE v.id = ?`, vaultID).Scan(&q.owner, &q.owned, &own)
	q.mb = defaultQuotaMB
	if own.Valid {
		q.mb = own.Int64
	}
	return q, err
}

// recordBlob records a stored blob and counts it against the vault's owner.
// The room left is checked again in the same transaction, so uploads racing
// each other cannot together exceed the quota. A quota lowered since the
// upload started does not cut it off.
func (s *Service) recordBlob(vaultID, userID, blobID string, size, defaultQuotaMB int64, started quota) error {
	tx, err := s.st.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if ok, err := mayWriteTx(tx, vaultID, userID); err != nil {
		return err
	} else if !ok {
		return ErrForbidden
	}
	now, err := vaultQuota(tx, vaultID, defaultQuotaMB)
	if err != nil {
		return err
	}
	if now.owner == started.owner && now.mb != 0 && (started.mb == 0 || started.mb > now.mb) {
		now.mb = started.mb
	}
	if !now.fits(size) {
		return ErrQuotaExceeded
	}
	if _, err := tx.Exec(`INSERT INTO blobs (vault_id, id, size, created) VALUES (?,?,?,?)`, vaultID, blobID, size, store.Now()); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE users SET owned_bytes = owned_bytes + ? WHERE id = (SELECT owner_id FROM vaults WHERE id = ?)`, size, vaultID); err != nil {
		return err
	}
	return tx.Commit()
}
