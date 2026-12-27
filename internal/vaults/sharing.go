package vaults

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/tessera-notes/tessera-server/internal/ids"
)

// Errors for the sharing records.
var (
	ErrStale         = errors.New("stale")
	ErrAlreadyMember = errors.New("already_member")
)

// UserEnvelope is a sealed epoch key for one user, sent with a new epoch.
type UserEnvelope struct {
	UserID string `json:"userId"`
	Sealed string `json:"sealed"`
}

// Member is one entry of GET /members.
type Member struct {
	UserID string `json:"userId"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Status string `json:"status"`
	// Deleted marks a member of the chain whose account an admin deleted:
	// it has no email and no member row, and stays in the chain until the
	// owner removes it.
	Deleted bool `json:"deleted,omitempty"`
}

// chainMembers replays the vault's membership chain, inside tx, to the
// members it names now with their roles. The server does not verify the
// records (clients do); one that does not parse names nobody.
func chainMembers(tx *sql.Tx, vaultID string) (map[string]string, error) {
	out := map[string]string{}
	owner := ""
	err := eachRow(tx, func(rows *sql.Rows) error {
		var rec string
		var m memberRecord
		if err := rows.Scan(&rec); err != nil {
			return err
		}
		if json.Unmarshal([]byte(rec), &m) != nil {
			return nil
		}
		switch m.Op {
		case "create":
			out[m.UserID], owner = "owner", m.UserID
		case "add", "role":
			out[m.UserID] = m.Role
		case "remove":
			delete(out, m.UserID)
		case "transfer":
			if _, ok := out[owner]; ok {
				out[owner] = "editor"
			}
			out[m.UserID], owner = "owner", m.UserID
		}
		return nil
	}, `SELECT record FROM membership WHERE vault_id = ? ORDER BY version`, vaultID)
	return out, err
}

// deletedMembers are the members the vault's chain names, with their roles,
// whose accounts no longer exist: deleted by an admin, so without a member
// row, envelopes or grants.
func deletedMembers(tx *sql.Tx, vaultID string) (map[string]string, error) {
	chain, err := chainMembers(tx, vaultID)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for id, role := range chain {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE id = ?`, id).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out[id] = role
		}
	}
	return out, nil
}

// ownerTx checks, inside tx, that userID is a member and the current owner.
func ownerTx(tx *sql.Tx, vaultID, userID string) error {
	var owner string
	if err := tx.QueryRow(`SELECT owner_id FROM vaults WHERE id = ?`, vaultID).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if owner != userID {
		return ErrForbidden
	}
	return nil
}

type memberRecord struct {
	VaultID      string  `json:"vaultId"`
	Version      int     `json:"version"`
	Prev         *string `json:"prev"`
	Op           string  `json:"op"`
	UserID       string  `json:"userId"`
	Role         string  `json:"role"`
	BoxPublic    string  `json:"boxPublic"`
	SignPublic   string  `json:"signPublic"`
	NextSignHash string  `json:"nextSignHash"`
	// Request is the member's key-change request, carried by rekey and
	// commit-next records.
	Request *Signed `json:"request"`
	// Acceptance is the invitee's signed acceptance, carried by an add
	// that commits a next key.
	Acceptance *Signed `json:"acceptance"`
}

// registeredKeys reads, inside tx, the account keys a user registered with
// their password.
func registeredKeys(tx *sql.Tx, userID string) (accountKeys, error) {
	var k accountKeys
	err := tx.QueryRow(`SELECT box_public, sign_public, next_sign_hash FROM users WHERE id = ?`, userID).Scan(&k.box, &k.sign, &k.next)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrBadRequest
	}
	return k, err
}

// accountKeys are an account's public keys and next-key commitment.
type accountKeys struct{ box, sign, next string }

// AppendMembership stores the next membership record and updates members and
// the vault owner from it. The server does not verify the signature or the
// prev hash (clients do); it checks the structural rules.
func (s *Service) AppendMembership(ctx context.Context, vaultID, userID string, version int, record json.RawMessage, sig string) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, userID); err != nil {
		return err
	}
	var m memberRecord
	if !isB64(sig, 64) || json.Unmarshal(record, &m) != nil || m.VaultID != vaultID || m.Version != version ||
		!ids.Valid(m.UserID) || m.Prev == nil || *m.Prev == "" {
		return ErrBadRequest
	}
	var head int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM membership WHERE vault_id = ?`, vaultID).Scan(&head); err != nil {
		return err
	}
	if version != head+1 {
		return ErrStale
	}
	var role, status string
	err = tx.QueryRow(`SELECT role, status FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, m.UserID).Scan(&role, &status)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	switch m.Op {
	case "add":
		if m.Role != "editor" && m.Role != "reader" {
			return ErrBadRequest
		}
		if !exists {
			return ErrNotFound
		}
		if status == "active" {
			return ErrAlreadyMember
		}
		// The member row exists only because an invite was accepted. The
		// keys, role and commitment must be those from that invite; the
		// commitment was bound to the registered one on accept, and the add
		// that commits it embeds the invitee's signed acceptance as sent.
		var inviteID, inviteRole, box, sign, next, acceptSig string
		err = tx.QueryRow(`SELECT id, role, accepted_box, accepted_sign, accepted_next, accepted_sig FROM invites WHERE vault_id = ? AND accepted_user = ? AND status = 'accepted'`, vaultID, m.UserID).Scan(&inviteID, &inviteRole, &box, &sign, &next, &acceptSig)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBadRequest
		}
		if err != nil {
			return err
		}
		if m.Role != inviteRole || m.BoxPublic != box || m.SignPublic != sign || m.NextSignHash != next {
			return ErrBadRequest
		}
		if next == "" && m.Acceptance != nil ||
			next != "" && (m.Acceptance == nil || m.Acceptance.Signature != acceptSig || !sameAcceptance(m.Acceptance.Record, vaultID, inviteID, m)) {
			return ErrBadRequest
		}
		if _, err = tx.Exec(`UPDATE members SET role = ?, status = 'active' WHERE vault_id = ? AND user_id = ?`, m.Role, vaultID, m.UserID); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM invites WHERE vault_id = ? AND accepted_user = ?`, vaultID, m.UserID)
	case "role":
		if m.Role != "editor" && m.Role != "reader" {
			return ErrBadRequest
		}
		if !exists || status != "active" || role == "owner" {
			return ErrBadRequest
		}
		if err := sameKeys(tx, vaultID, m); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE members SET role = ? WHERE vault_id = ? AND user_id = ?`, m.Role, vaultID, m.UserID)
	case "remove":
		if !exists {
			// A member whose account was deleted has no row left, only
			// its place in the chain, which the owner removes it from.
			gone, err := deletedMembers(tx, vaultID)
			if err != nil {
				return err
			}
			if r, ok := gone[m.UserID]; !ok || r == "owner" {
				return ErrBadRequest
			}
		} else if role == "owner" {
			return ErrBadRequest
		}
		if err := sameKeys(tx, vaultID, m); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM members WHERE vault_id = ? AND user_id = ?`,
			`DELETE FROM envelopes WHERE vault_id = ? AND user_id = ?`,
			`DELETE FROM grants WHERE vault_id = ? AND user_id = ?`,
			`DELETE FROM key_changes WHERE vault_id = ? AND user_id = ?`,
		} {
			if _, err = tx.Exec(q, vaultID, m.UserID); err != nil {
				return err
			}
		}
	case "transfer":
		if m.Role != "owner" || !exists || status != "active" || role != "editor" {
			return ErrBadRequest
		}
		if err := sameKeys(tx, vaultID, m); err != nil {
			return err
		}
		// The vault's bytes move with it, even over the new owner's quota.
		var size int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(size), 0) FROM blobs WHERE vault_id = ?`, vaultID).Scan(&size); err != nil {
			return err
		}
		for _, q := range []struct {
			q    string
			args []any
		}{
			{`UPDATE users SET owned_bytes = owned_bytes - ? WHERE id = ?`, []any{size, userID}},
			{`UPDATE users SET owned_bytes = owned_bytes + ? WHERE id = ?`, []any{size, m.UserID}},
			{`UPDATE members SET role = 'editor' WHERE vault_id = ? AND user_id = ?`, []any{vaultID, userID}},
			{`UPDATE members SET role = 'owner' WHERE vault_id = ? AND user_id = ?`, []any{vaultID, m.UserID}},
			{`UPDATE vaults SET owner_id = ? WHERE id = ?`, []any{m.UserID, vaultID}},
		} {
			if _, err = tx.Exec(q.q, q.args...); err != nil {
				return err
			}
		}
	case "rekey", "commit-next":
		// The member's keys change, or gain a commitment; the role does not.
		if !exists || status != "active" || m.Role != role {
			return ErrBadRequest
		}
		var reg accountKeys
		if reg, err = registeredKeys(tx, m.UserID); err != nil {
			return err
		}
		if m.Op == "rekey" {
			if m.BoxPublic != reg.box || m.SignPublic != reg.sign || m.NextSignHash != reg.next ||
				m.Request == nil || !validKeyChange(m.Request.Record, m.Request.Signature, vaultID, m.UserID, "rekey", reg) {
				return ErrBadRequest
			}
		} else {
			if err := sameKeys(tx, vaultID, m); err != nil {
				return err
			}
			if err := uncommitted(tx, vaultID, m.UserID); err != nil {
				return err
			}
			if reg.next == "" || m.NextSignHash != reg.next {
				return ErrBadRequest
			}
			// Only the owner commits for itself without a request, so it
			// cannot plant a commitment for someone else.
			if m.Request == nil {
				if m.UserID != userID {
					return ErrBadRequest
				}
			} else if !validKeyChange(m.Request.Record, m.Request.Signature, vaultID, m.UserID, "commit-next", reg) ||
				oldSignKey(m.Request.Record) != m.SignPublic {
				// sameKeys made m.SignPublic the member's latest chain key.
				return ErrBadRequest
			}
		}
		// It answers the member's pending request, if any.
		_, err = tx.Exec(`DELETE FROM key_changes WHERE vault_id = ? AND user_id = ?`, vaultID, m.UserID)
	default:
		return ErrBadRequest
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO membership (vault_id, version, record, signature) VALUES (?,?,?,?)`, vaultID, version, string(record), sig); err != nil {
		return err
	}
	return tx.Commit()
}

// sameAcceptance reports whether an embedded acceptance names this vault,
// invite and add record: its member, keys and commitment. The server does
// not verify the signature (clients do).
func sameAcceptance(record json.RawMessage, vaultID, inviteID string, m memberRecord) bool {
	var a struct {
		VaultID      string `json:"vaultId"`
		UserID       string `json:"userId"`
		InviteID     string `json:"inviteId"`
		BoxPublic    string `json:"boxPublic"`
		SignPublic   string `json:"signPublic"`
		NextSignHash string `json:"nextSignHash"`
	}
	return json.Unmarshal(record, &a) == nil && a.VaultID == vaultID && a.UserID == m.UserID && a.InviteID == inviteID &&
		a.BoxPublic == m.BoxPublic && a.SignPublic == m.SignPublic && a.NextSignHash == m.NextSignHash
}

// oldSignKey is the sign key a key-change request says it is made for.
func oldSignKey(record json.RawMessage) string {
	var r struct {
		OldSignPublic string `json:"oldSignPublic"`
	}
	if json.Unmarshal(record, &r) != nil {
		return ""
	}
	return r.OldSignPublic
}

// sameKeys requires the record's keys to equal those in the user's latest
// record in the chain: a rekey legitimately changes them.
func sameKeys(tx *sql.Tx, vaultID string, m memberRecord) error {
	rows, err := tx.Query(`SELECT record FROM membership WHERE vault_id = ? ORDER BY version DESC`, vaultID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var rec string
		var prior memberRecord
		if err := rows.Scan(&rec); err != nil {
			return err
		}
		if json.Unmarshal([]byte(rec), &prior) != nil || prior.UserID != m.UserID || prior.BoxPublic == "" {
			continue
		}
		if prior.BoxPublic != m.BoxPublic || prior.SignPublic != m.SignPublic {
			return ErrBadRequest
		}
		return nil
	}
	return rows.Err()
}

// uncommitted refuses a commit-next for a user whose chain entry already
// commits to a next key. The commitment is set by create, add and
// commit-next and replaced by rekey; other ops leave it as it is.
func uncommitted(tx *sql.Tx, vaultID, userID string) error {
	rows, err := tx.Query(`SELECT record FROM membership WHERE vault_id = ? ORDER BY version DESC`, vaultID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var rec string
		var prior memberRecord
		if err := rows.Scan(&rec); err != nil {
			return err
		}
		if json.Unmarshal([]byte(rec), &prior) != nil || prior.UserID != userID {
			continue
		}
		switch prior.Op {
		case "create", "add", "commit-next", "rekey":
			if prior.NextSignHash != "" {
				return ErrBadRequest
			}
			return nil
		}
	}
	return rows.Err()
}

// AppendEpoch stores the next epoch record with the envelopes created for it.
func (s *Service) AppendEpoch(ctx context.Context, vaultID, userID string, epoch int, record json.RawMessage, sig string, envs []UserEnvelope) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, userID); err != nil {
		return err
	}
	var e struct {
		VaultID           string `json:"vaultId"`
		Epoch             int    `json:"epoch"`
		MembershipVersion *int   `json:"membershipVersion"`
	}
	if !isB64(sig, 64) || json.Unmarshal(record, &e) != nil || e.VaultID != vaultID || e.Epoch != epoch {
		return ErrBadRequest
	}
	for _, v := range envs {
		if !isB64(v.Sealed, 0) {
			return ErrBadRequest
		}
	}
	var max int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(epoch), 0) FROM epochs WHERE vault_id = ?`, vaultID).Scan(&max); err != nil {
		return err
	}
	if epoch != max+1 {
		return ErrStale
	}
	var last string
	if err := tx.QueryRow(`SELECT record FROM epochs WHERE vault_id = ? AND epoch = ?`, vaultID, max).Scan(&last); err != nil {
		return err
	}
	var prev struct {
		MembershipVersion *int `json:"membershipVersion"`
	}
	if err := json.Unmarshal([]byte(last), &prev); err != nil {
		return err
	}
	if orOne(e.MembershipVersion) < orOne(prev.MembershipVersion) {
		return ErrBadRequest
	}
	if _, err := tx.Exec(`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES (?,?,?,?)`, vaultID, epoch, string(record), sig); err != nil {
		return err
	}
	var gone map[string]string
	for _, v := range envs {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, v.UserID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			// The chain still names a member whose account was deleted, so
			// the owner seals to it until removing it; there is nobody to
			// store the envelope for.
			if gone == nil {
				if gone, err = deletedMembers(tx, vaultID); err != nil {
					return err
				}
			}
			if _, ok := gone[v.UserID]; ok {
				continue
			}
			return ErrBadRequest
		}
		if _, err := tx.Exec(`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES (?,?,?,?) ON CONFLICT(vault_id, epoch, user_id) DO UPDATE SET sealed = excluded.sealed`, vaultID, epoch, v.UserID, v.Sealed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func orOne(p *int) int {
	if p == nil {
		return 1
	}
	return *p
}

// PutGrant stores a user's grant record and replaces that user's envelopes
// for the listed epochs.
func (s *Service) PutGrant(ctx context.Context, vaultID, ownerID, userID string, record json.RawMessage, sig string, envs []Envelope) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ownerTx(tx, vaultID, ownerID); err != nil {
		return err
	}
	var g struct {
		VaultID string `json:"vaultId"`
		UserID  string `json:"userId"`
	}
	if !isB64(sig, 64) || json.Unmarshal(record, &g) != nil || g.VaultID != vaultID || g.UserID != userID {
		return ErrBadRequest
	}
	for _, e := range envs {
		if !isB64(e.Sealed, 0) {
			return ErrBadRequest
		}
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	for _, e := range envs {
		if err := tx.QueryRow(`SELECT COUNT(*) FROM epochs WHERE vault_id = ? AND epoch = ?`, vaultID, e.Epoch).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrBadRequest
		}
		if _, err := tx.Exec(`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES (?,?,?,?) ON CONFLICT(vault_id, epoch, user_id) DO UPDATE SET sealed = excluded.sealed`, vaultID, e.Epoch, userID, e.Sealed); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO grants (vault_id, user_id, record, signature) VALUES (?,?,?,?) ON CONFLICT(vault_id, user_id) DO UPDATE SET record = excluded.record, signature = excluded.signature`, vaultID, userID, string(record), sig); err != nil {
		return err
	}
	return tx.Commit()
}

// Members lists a vault's members, for any member including pending ones,
// and after them the chain's members whose accounts were deleted, marked
// as such.
func (s *Service) Members(vaultID, userID string) ([]Member, error) {
	tx, err := s.st.DB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members WHERE vault_id = ? AND user_id = ?`, vaultID, userID).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	out := []Member{}
	err = eachRow(tx, func(rows *sql.Rows) error {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Email, &m.Role, &m.Status); err != nil {
			return err
		}
		out = append(out, m)
		return nil
	}, `SELECT m.user_id, u.email, m.role, m.status FROM members m JOIN users u ON u.id = m.user_id WHERE m.vault_id = ? ORDER BY (m.role = 'owner') DESC, u.email`, vaultID)
	if err != nil {
		return nil, err
	}
	gone, err := deletedMembers(tx, vaultID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(gone))
	for id := range gone {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		out = append(out, Member{UserID: id, Role: gone[id], Status: "active", Deleted: true})
	}
	return out, nil
}
