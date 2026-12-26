package vaults

import (
	"context"
	"database/sql"
	"errors"

	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// Errors for invites.
var (
	ErrUsed    = errors.New("used")
	ErrExpired = errors.New("expired")
)

const (
	maxInviteAheadMs = 30 * 24 * 60 * 60 * 1000
	maxSealedKeys    = 64 * 1024
)

// InviteInfo is the body of GET /invites/{id}.
type InviteInfo struct {
	VaultID    string `json:"vaultId"`
	Role       string `json:"role"`
	ExpiresAt  int64  `json:"expiresAt"`
	SealedKeys string `json:"sealedKeys"`
}

// AcceptedBy is what an owner needs to activate an accepted invite.
type AcceptedBy struct {
	UserID     string `json:"userId"`
	Email      string `json:"email"`
	BoxPublic  string `json:"boxPublic"`
	SignPublic string `json:"signPublic"`
	// NextSignHash is the invitee's next-key commitment, "" when none.
	NextSignHash string `json:"nextSignHash"`
	// AcceptanceSignature is the invitee's signature of its acceptance,
	// sent with a commitment, "" when none.
	AcceptanceSignature string `json:"acceptanceSignature"`
	MAC                 string `json:"mac"`
}

// InviteSummary is one entry of GET /vaults/{id}/invites.
type InviteSummary struct {
	ID        string      `json:"id"`
	Role      string      `json:"role"`
	ExpiresAt int64       `json:"expiresAt"`
	Status    string      `json:"status"`
	Accepted  *AcceptedBy `json:"accepted,omitempty"`
}

// AcceptInput is the body of POST /invites/{id}/accept.
type AcceptInput struct {
	BoxPublic  string `json:"boxPublic"`
	SignPublic string `json:"signPublic"`
	// NextSignHash must be the caller's registered commitment, "" when none.
	NextSignHash string `json:"nextSignHash"`
	// AcceptanceSignature is required with a commitment and refused
	// without one: the add record that commits the key embeds it.
	AcceptanceSignature string     `json:"acceptanceSignature"`
	MAC                 string     `json:"mac"`
	Envelopes           []Envelope `json:"envelopes"`
}

// CreateInvite stores a single-use invite for the owner. The server keeps the
// sealed payload as given; only someone holding the link secret can open it.
func (s *Service) CreateInvite(ctx context.Context, vaultID, ownerID, id, role string, expiresAt int64, sealedKeys string) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, ownerID); err != nil {
		return err
	}
	now := store.Now()
	if !ids.Valid(id) || (role != "editor" && role != "reader") || expiresAt <= now || expiresAt > now+maxInviteAheadMs ||
		len(sealedKeys) > maxSealedKeys || !isB64(sealedKeys, 0) {
		return ErrBadRequest
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM invites WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	if _, err := tx.Exec(`INSERT INTO invites (id, vault_id, role, expires_at, sealed_keys, status, created) VALUES (?,?,?,?,?,'open',?)`, id, vaultID, role, expiresAt, sealedKeys, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ListInvites returns the vault's open and accepted invites to its owner.
// An unaccepted invite past its expiry is still listed as open; the owner's
// client compares expiresAt itself.
func (s *Service) ListInvites(vaultID, userID string) ([]InviteSummary, error) {
	role, _, err := s.Access(vaultID, userID)
	if err != nil {
		return nil, err
	}
	if role != "owner" {
		return nil, ErrForbidden
	}
	rows, err := s.st.DB.Query(`SELECT i.id, i.role, i.expires_at, i.status, i.accepted_user, u.email, i.accepted_box, i.accepted_sign, i.accepted_next, i.accepted_sig, i.accepted_mac
		FROM invites i LEFT JOIN users u ON u.id = i.accepted_user WHERE i.vault_id = ? ORDER BY i.created, i.id`, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InviteSummary{}
	for rows.Next() {
		var v InviteSummary
		var user, email, box, sign, mac sql.NullString
		var next, acceptSig string
		if err := rows.Scan(&v.ID, &v.Role, &v.ExpiresAt, &v.Status, &user, &email, &box, &sign, &next, &acceptSig, &mac); err != nil {
			return nil, err
		}
		if v.Status == "accepted" {
			v.Accepted = &AcceptedBy{UserID: user.String, Email: email.String, BoxPublic: box.String, SignPublic: sign.String, NextSignHash: next, AcceptanceSignature: acceptSig, MAC: mac.String}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteInvite revokes an invite. If it was accepted but not yet activated,
// the pending member and the envelopes they stored go with it.
func (s *Service) DeleteInvite(ctx context.Context, vaultID, ownerID, inviteID string) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, ownerID); err != nil {
		return err
	}
	var user sql.NullString
	err = tx.QueryRow(`SELECT accepted_user FROM invites WHERE id = ? AND vault_id = ?`, inviteID, vaultID).Scan(&user)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if user.Valid {
		var pending int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ? AND status = 'pending'`, vaultID, user.String).Scan(&pending); err != nil {
			return err
		}
		if pending > 0 {
			for _, q := range []string{
				`DELETE FROM envelopes WHERE vault_id = ? AND user_id = ?`,
				`DELETE FROM members WHERE vault_id = ? AND user_id = ?`,
			} {
				if _, err := tx.Exec(q, vaultID, user.String); err != nil {
					return err
				}
			}
		}
	}
	if _, err := tx.Exec(`DELETE FROM invites WHERE id = ?`, inviteID); err != nil {
		return err
	}
	return tx.Commit()
}

// inviteState checks an invite in the protocol's order: unknown, expired,
// used. It returns the invite's vault.
func inviteState(tx *sql.Tx, id string) (vaultID, role string, expiresAt int64, sealed, status string, err error) {
	if !ids.Valid(id) {
		return "", "", 0, "", "", ErrNotFound
	}
	err = tx.QueryRow(`SELECT vault_id, role, expires_at, sealed_keys, status FROM invites WHERE id = ?`, id).Scan(&vaultID, &role, &expiresAt, &sealed, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", 0, "", "", ErrNotFound
	}
	if err != nil {
		return
	}
	if expiresAt <= store.Now() {
		err = ErrExpired
	} else if status != "open" {
		err = ErrUsed
	}
	return
}

// GetInvite returns what an invitee needs to preview an invite.
func (s *Service) GetInvite(ctx context.Context, id string) (InviteInfo, error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return InviteInfo{}, err
	}
	defer tx.Rollback()
	vaultID, role, exp, sealed, _, err := inviteState(tx, id)
	if err != nil {
		return InviteInfo{}, err
	}
	return InviteInfo{VaultID: vaultID, Role: role, ExpiresAt: exp, SealedKeys: sealed}, nil
}

// AcceptInvite adds the caller to the invite's vault as a pending member and
// stores the envelopes they sealed to themselves. It returns the vault and its
// head, for the notice to the owner's devices.
func (s *Service) AcceptInvite(ctx context.Context, userID, id string, in AcceptInput) (vaultID string, head int64, err error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	vaultID, role, _, _, _, err := inviteState(tx, id)
	if err != nil {
		return "", 0, err
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&n); err != nil {
		return "", 0, err
	}
	if n > 0 {
		return "", 0, ErrAlreadyMember
	}
	if !isB64(in.BoxPublic, 32) || !isB64(in.SignPublic, 32) || !isB64(in.MAC, 32) || len(in.Envelopes) == 0 {
		return "", 0, ErrBadRequest
	}
	reg, err := registeredKeys(tx, userID)
	if err != nil {
		return "", 0, err
	}
	if in.NextSignHash != reg.next {
		return "", 0, ErrBadRequest
	}
	if in.NextSignHash == "" && in.AcceptanceSignature != "" || in.NextSignHash != "" && !isB64(in.AcceptanceSignature, 64) {
		return "", 0, ErrBadRequest
	}
	seen := map[int]bool{}
	for _, e := range in.Envelopes {
		if !isB64(e.Sealed, 0) || seen[e.Epoch] {
			return "", 0, ErrBadRequest
		}
		seen[e.Epoch] = true
		if err := tx.QueryRow(`SELECT COUNT(*) FROM epochs WHERE vault_id = ? AND epoch = ?`, vaultID, e.Epoch).Scan(&n); err != nil {
			return "", 0, err
		}
		if n == 0 {
			return "", 0, ErrBadRequest
		}
	}
	if _, err := tx.Exec(`INSERT INTO members (vault_id, user_id, role, status) VALUES (?,?,?,'pending')`, vaultID, userID, role); err != nil {
		return "", 0, err
	}
	for _, e := range in.Envelopes {
		if _, err := tx.Exec(`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES (?,?,?,?)`, vaultID, e.Epoch, userID, e.Sealed); err != nil {
			return "", 0, err
		}
	}
	if _, err := tx.Exec(`UPDATE invites SET status = 'accepted', accepted_user = ?, accepted_box = ?, accepted_sign = ?, accepted_next = ?, accepted_sig = ?, accepted_mac = ?, accepted_at = ? WHERE id = ?`, userID, in.BoxPublic, in.SignPublic, in.NextSignHash, in.AcceptanceSignature, in.MAC, store.Now(), id); err != nil {
		return "", 0, err
	}
	if err := tx.QueryRow(`SELECT head_seq FROM vaults WHERE id = ?`, vaultID).Scan(&head); err != nil {
		return "", 0, err
	}
	if err := tx.Commit(); err != nil {
		return "", 0, err
	}
	return vaultID, head, nil
}
