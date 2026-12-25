package vaults

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/tessera-notes/tessera-server/internal/store"
)

// KeyChange is one entry of GET /vaults/{id}/key-changes: a member's signed
// request that the owner append a rekey or commit-next record for them.
type KeyChange struct {
	UserID    string          `json:"userId"`
	Kind      string          `json:"kind"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
	Created   int64           `json:"created"`
}

// KeyChangeInput is the body of POST /vaults/{id}/key-changes.
type KeyChangeInput struct {
	Kind      string          `json:"kind"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

// validKeyChange checks a key-change request's structure and that it names
// the account's registered keys. The server does not verify the signature
// (clients do).
func validKeyChange(record json.RawMessage, sig, vaultID, userID, kind string, reg accountKeys) bool {
	var r struct {
		VaultID         string `json:"vaultId"`
		UserID          string `json:"userId"`
		Kind            string `json:"kind"`
		OldSignPublic   string `json:"oldSignPublic"`
		NextSignPublic  string `json:"nextSignPublic"`
		NewBoxPublic    string `json:"newBoxPublic"`
		NewSignPublic   string `json:"newSignPublic"`
		NewNextSignHash string `json:"newNextSignHash"`
		NextSignHash    string `json:"nextSignHash"`
	}
	if !isB64(sig, 64) || json.Unmarshal(record, &r) != nil || r.VaultID != vaultID || r.UserID != userID ||
		r.Kind != kind || !isB64(r.OldSignPublic, 32) {
		return false
	}
	switch kind {
	case "rekey":
		return isB64(r.NextSignPublic, 32) && r.NewBoxPublic == reg.box && r.NewSignPublic == reg.sign && r.NewNextSignHash == reg.next
	case "commit-next":
		return reg.next != "" && r.NextSignHash == reg.next
	}
	return false
}

// PutKeyChange stores an active non-owner member's key-change request,
// replacing any earlier one of theirs. It returns the vault's head, for the
// notice to the owner's devices.
func (s *Service) PutKeyChange(ctx context.Context, vaultID, userID string, in KeyChangeInput) (head int64, err error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var role, status string
	err = tx.QueryRow(`SELECT role, status FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	// The owner appends its own records; a pending member has no keys in
	// the chain yet.
	if role == "owner" || status != "active" {
		return 0, ErrForbidden
	}
	reg, err := registeredKeys(tx, userID)
	if err != nil {
		return 0, err
	}
	if !validKeyChange(in.Record, in.Signature, vaultID, userID, in.Kind, reg) {
		return 0, ErrBadRequest
	}
	if in.Kind == "commit-next" {
		if err := uncommitted(tx, vaultID, userID); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO key_changes (vault_id, user_id, kind, record, signature, created) VALUES (?,?,?,?,?,?)
		ON CONFLICT(vault_id, user_id) DO UPDATE SET kind = excluded.kind, record = excluded.record, signature = excluded.signature, created = excluded.created`,
		vaultID, userID, in.Kind, string(in.Record), in.Signature, store.Now()); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`SELECT head_seq FROM vaults WHERE id = ?`, vaultID).Scan(&head); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return head, nil
}

// ListKeyChanges returns the vault's pending key-change requests to its owner.
func (s *Service) ListKeyChanges(vaultID, userID string) ([]KeyChange, error) {
	role, _, err := s.Access(vaultID, userID)
	if err != nil {
		return nil, err
	}
	if role != "owner" {
		return nil, ErrForbidden
	}
	rows, err := s.st.DB.Query(`SELECT user_id, kind, record, signature, created FROM key_changes WHERE vault_id = ? ORDER BY created, user_id`, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KeyChange{}
	for rows.Next() {
		var k KeyChange
		var rec string
		if err := rows.Scan(&k.UserID, &k.Kind, &rec, &k.Signature, &k.Created); err != nil {
			return nil, err
		}
		k.Record = json.RawMessage(rec)
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeleteKeyChange drops a member's pending request, for the owner.
func (s *Service) DeleteKeyChange(ctx context.Context, vaultID, ownerID, userID string) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, ownerID); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM key_changes WHERE vault_id = ? AND user_id = ?`, vaultID, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}
