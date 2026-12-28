// Package admin implements the server administration: the settings an admin
// may change, the accounts list, disabling and deleting accounts and sign-up
// codes. It
// sees only emails, sizes, timestamps and counts, never notes or file names.
package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/secret"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// Errors map to protocol error codes.
var (
	ErrForbidden  = errors.New("forbidden")
	ErrNotFound   = errors.New("not_found")
	ErrBadRequest = errors.New("bad_request")
	// ErrLastAdmin: the change would leave no enabled admin.
	ErrLastAdmin = errors.New("last_admin")
	// ErrSelf: an admin tried to disable or delete its own account.
	ErrSelf = errors.New("self")
)

// The settings keys an admin value is stored under.
const (
	KeySignupMode     = "signup_mode"
	KeyDefaultQuotaMB = "default_quota_mb"
	// KeyRetentionDays and KeyDeletedRetentionDays are the retention periods
	// of replaced versions and of deleted files.
	KeyRetentionDays        = "retention_days"
	KeyDeletedRetentionDays = "deleted_retention_days"
	// KeyHousekeepingLast holds the latest housekeeping report as JSON.
	KeyHousekeepingLast = "housekeeping_last"
)

// Sign-up code lifetimes, in days.
const (
	DefaultCodeDays = 7
	MaxCodeDays     = 30
	maxNote         = 200
	dayMs           = 24 * 60 * 60 * 1000
)

// Env holds the environment's values of the admin-changeable settings.
type Env struct {
	SignupMode           string
	DefaultQuotaMB       int64
	RetentionDays        int
	DeletedRetentionDays int
	// RetentionSeconds is the test-only override of both retention periods
	// (config.Config.RetentionSeconds).
	RetentionSeconds int
}

// EnvOf takes the environment's values from the configuration.
func EnvOf(c config.Config) Env {
	return Env{
		SignupMode: c.SignupMode, DefaultQuotaMB: c.DefaultQuotaMB,
		RetentionDays: c.RetentionDays, DeletedRetentionDays: c.DeletedRetentionDays, RetentionSeconds: c.RetentionSeconds,
	}
}

// Service implements the admin operations.
type Service struct {
	st  *store.Store
	env Env
}

// New creates the service.
func New(st *store.Store, env Env) *Service { return &Service{st: st, env: env} }

// Value is a setting and where it comes from: "admin" when stored by an
// admin, "env" when it is the environment's.
type Value[T any] struct {
	Value  T      `json:"value"`
	Source string `json:"source"`
}

// Settings are the admin-changeable settings in effect.
type Settings struct {
	SignupMode     Value[string] `json:"signupMode"`
	DefaultQuotaMB Value[int64]  `json:"defaultQuotaMB"`
	RetentionDays  Value[int]    `json:"retentionDays"`
	// DeletedRetentionDays is never below RetentionDays (see retention).
	DeletedRetentionDays Value[int] `json:"deletedRetentionDays"`
}

func validDays(n int) bool { return n >= 1 && n <= config.MaxRetentionDays }

// storedDays is the value in effect of a retention setting: the stored one
// when it parses, else the environment's.
func storedDays(stored string, env int) Value[int] {
	if n, err := strconv.Atoi(stored); err == nil && validDays(n) {
		return Value[int]{n, "admin"}
	}
	return Value[int]{env, "env"}
}

// retention is the one rule for the retention values in effect, given the
// stored ones ("" when unset): each is the stored value, else the
// environment's, and deleted files are never kept for less time than
// replaced versions. So a lower deleted value applies again once the other
// is lowered to it.
func (s *Service) retention(storedVersions, storedDeleted string) (versions, deleted Value[int]) {
	versions = storedDays(storedVersions, s.env.RetentionDays)
	deleted = storedDays(storedDeleted, s.env.DeletedRetentionDays)
	deleted.Value = max(deleted.Value, versions.Value)
	return versions, deleted
}

func (s *Service) storedRetention() (versions, deleted string, err error) {
	if versions, err = s.st.Setting(KeyRetentionDays); err != nil {
		return "", "", err
	}
	deleted, err = s.st.Setting(KeyDeletedRetentionDays)
	return versions, deleted, err
}

func validMode(m string) bool { return m == "open" || m == "invite" || m == "closed" }

func validQuota(n int64) bool { return n >= 0 && n <= config.MaxQuotaMB }

// Settings reads the settings in effect. A stored value wins over the
// environment; one that does not parse is ignored.
func (s *Service) Settings() (Settings, error) {
	out := Settings{
		SignupMode:     Value[string]{s.env.SignupMode, "env"},
		DefaultQuotaMB: Value[int64]{s.env.DefaultQuotaMB, "env"},
	}
	mode, err := s.st.Setting(KeySignupMode)
	if err != nil {
		return Settings{}, err
	}
	if validMode(mode) {
		out.SignupMode = Value[string]{mode, "admin"}
	}
	quota, err := s.st.Setting(KeyDefaultQuotaMB)
	if err != nil {
		return Settings{}, err
	}
	if n, err := strconv.ParseInt(quota, 10, 64); err == nil && validQuota(n) {
		out.DefaultQuotaMB = Value[int64]{n, "admin"}
	}
	versions, deleted, err := s.storedRetention()
	if err != nil {
		return Settings{}, err
	}
	out.RetentionDays, out.DeletedRetentionDays = s.retention(versions, deleted)
	return out, nil
}

// Periods are the retention periods in effect.
func (s *Service) Periods() (config.Periods, error) {
	if s.env.RetentionSeconds > 0 {
		d := time.Duration(s.env.RetentionSeconds) * time.Second
		return config.Periods{Versions: d, Deleted: d}, nil
	}
	set, err := s.Settings()
	if err != nil {
		return config.Periods{}, err
	}
	return config.Periods{Versions: Days(set.RetentionDays.Value), Deleted: Days(set.DeletedRetentionDays.Value)}, nil
}

// PreviewPeriods are the periods that setting these values (nil: unchanged)
// would put in effect, under the rules of UpdateSettings.
func (s *Service) PreviewPeriods(versions, deleted *int) (config.Periods, error) {
	storedVersions, storedDeleted, err := s.storedRetention()
	if err != nil {
		return config.Periods{}, err
	}
	if versions != nil {
		storedVersions = strconv.Itoa(*versions)
	}
	if deleted != nil {
		storedDeleted = strconv.Itoa(*deleted)
	}
	v, d := s.retention(storedVersions, storedDeleted)
	if deleted != nil && *deleted < v.Value {
		return config.Periods{}, ErrBadRequest
	}
	keep := config.Periods{Versions: Days(v.Value), Deleted: Days(d.Value)}
	// The test-only override stands in for the values not given.
	if override := time.Duration(s.env.RetentionSeconds) * time.Second; override > 0 {
		if versions == nil {
			keep.Versions = override
		}
		if deleted == nil {
			keep.Deleted = max(override, keep.Versions)
		}
	}
	return keep, nil
}

// Days is a retention period of n days.
func Days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// SignupMode is the sign-up mode in effect. When the database cannot be
// read, sign-up is closed.
func (s *Service) SignupMode() string {
	set, err := s.Settings()
	if err != nil {
		return "closed"
	}
	return set.SignupMode.Value
}

// DefaultQuotaMB is the quota in effect for accounts without their own, 0
// meaning unlimited.
func (s *Service) DefaultQuotaMB() (int64, error) {
	set, err := s.Settings()
	return set.DefaultQuotaMB.Value, err
}

// RecountOwned recomputes every account's owned bytes from the blobs of the
// vaults it owns, to correct any drift of the running counters.
func RecountOwned(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE users SET owned_bytes = (SELECT COALESCE(SUM(b.size), 0) FROM blobs b JOIN vaults v ON v.id = b.vault_id WHERE v.owner_id = users.id)`)
	return err
}

// Optional is a JSON field that may be missing, null or a value.
type Optional[T any] struct {
	Set   bool
	Null  bool
	Value T
}

// UnmarshalJSON records that the field was present.
func (o *Optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(b, []byte("null")) {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

// SettingsInput changes settings. A missing field stays; null hands the
// setting back to the environment.
type SettingsInput struct {
	SignupMode     Optional[string] `json:"signupMode"`
	DefaultQuotaMB Optional[int64]  `json:"defaultQuotaMB"`
	RetentionDays  Optional[int]    `json:"retentionDays"`
	// DeletedRetentionDays may not be set below the retention of versions in
	// effect. Raising RetentionDays past it carries it along.
	DeletedRetentionDays Optional[int] `json:"deletedRetentionDays"`
}

// UpdateSettings stores the changed settings and returns those in effect.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	if in.SignupMode.Set && !in.SignupMode.Null && !validMode(in.SignupMode.Value) ||
		in.DefaultQuotaMB.Set && !in.DefaultQuotaMB.Null && !validQuota(in.DefaultQuotaMB.Value) ||
		in.RetentionDays.Set && !in.RetentionDays.Null && !validDays(in.RetentionDays.Value) ||
		in.DeletedRetentionDays.Set && !in.DeletedRetentionDays.Null && !validDays(in.DeletedRetentionDays.Value) {
		return Settings{}, ErrBadRequest
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return Settings{}, err
	}
	defer tx.Rollback()
	if err := setTx(tx, KeySignupMode, in.SignupMode, func(v string) string { return v }); err != nil {
		return Settings{}, err
	}
	if err := setTx(tx, KeyDefaultQuotaMB, in.DefaultQuotaMB, func(v int64) string { return strconv.FormatInt(v, 10) }); err != nil {
		return Settings{}, err
	}
	if err := setTx(tx, KeyRetentionDays, in.RetentionDays, strconv.Itoa); err != nil {
		return Settings{}, err
	}
	if err := setTx(tx, KeyDeletedRetentionDays, in.DeletedRetentionDays, strconv.Itoa); err != nil {
		return Settings{}, err
	}
	// An explicit value is judged against what the change leaves in effect.
	if d := in.DeletedRetentionDays; d.Set && !d.Null {
		storedVersions, err := settingTx(tx, KeyRetentionDays)
		if err != nil {
			return Settings{}, err
		}
		if versions, _ := s.retention(storedVersions, ""); d.Value < versions.Value {
			return Settings{}, ErrBadRequest
		}
	}
	if err := tx.Commit(); err != nil {
		return Settings{}, err
	}
	return s.Settings()
}

// settingTx is a stored setting, "" when unset.
func settingTx(tx *sql.Tx, key string) (string, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func setTx[T any](tx *sql.Tx, key string, o Optional[T], format func(T) string) error {
	var err error
	switch {
	case !o.Set:
	case o.Null:
		_, err = tx.Exec(`DELETE FROM settings WHERE key = ?`, key)
	default:
		_, err = tx.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, format(o.Value))
	}
	return err
}

// ResetSettings removes every admin value, so the environment's apply. It
// returns the keys it cleared.
func (s *Service) ResetSettings() ([]string, error) {
	keys := []string{KeySignupMode, KeyDefaultQuotaMB, KeyRetentionDays, KeyDeletedRetentionDays}
	_, err := s.st.DB.Exec(`DELETE FROM settings WHERE key IN (?, ?, ?, ?)`, keys[0], keys[1], keys[2], keys[3])
	return keys, err
}

// IsAdmin reports whether the user is an enabled admin.
func (s *Service) IsAdmin(userID string) (bool, error) {
	var ok bool
	err := s.st.DB.QueryRow(`SELECT is_admin = 1 AND disabled = 0 FROM users WHERE id = ?`, userID).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// User is one entry of the accounts list.
type User struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	Created int64  `json:"created"`
	// LastSeen is when the account last signed in or made a request (at
	// most a minute off), 0 when never. Disabling and restores keep it.
	LastSeen   int64 `json:"lastSeen"`
	OwnedBytes int64 `json:"ownedBytes"`
	// QuotaMB is nil when the default applies.
	QuotaMB  *int64 `json:"quotaMB"`
	Disabled bool   `json:"disabled"`
	Admin    bool   `json:"admin"`
}

const userSelect = `SELECT u.id, u.email, u.created, u.last_seen, u.owned_bytes, u.quota_mb, u.disabled, u.is_admin FROM users u`

type scanner interface{ Scan(...any) error }

func scanUser(row scanner) (User, error) {
	var u User
	var quota sql.NullInt64
	if err := row.Scan(&u.ID, &u.Email, &u.Created, &u.LastSeen, &u.OwnedBytes, &quota, &u.Disabled, &u.Admin); err != nil {
		return User{}, err
	}
	if quota.Valid {
		u.QuotaMB = &quota.Int64
	}
	return u, nil
}

// Users lists every account, oldest first.
func (s *Service) Users() ([]User, error) {
	rows, err := s.st.DB.Query(userSelect + ` ORDER BY u.created, u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UserInput changes an account; missing fields stay. A null quotaMB goes
// back to the default.
type UserInput struct {
	Disabled *bool           `json:"disabled"`
	QuotaMB  Optional[int64] `json:"quotaMB"`
	Admin    *bool           `json:"admin"`
}

// UpdateUser applies an admin's change to an account. Disabling deletes the
// account's sessions and devices in the same transaction; its vaults and
// memberships stay. The caller must close the account's connections after.
func (s *Service) UpdateUser(ctx context.Context, callerID, id string, in UserInput) (User, error) {
	if in.QuotaMB.Set && !in.QuotaMB.Null && !validQuota(in.QuotaMB.Value) {
		return User{}, ErrBadRequest
	}
	if in.Disabled != nil && *in.Disabled && id == callerID {
		return User{}, ErrSelf
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	// The caller's rights are checked again where the change is made.
	var allowed bool
	if err := tx.QueryRow(`SELECT is_admin = 1 AND disabled = 0 FROM users WHERE id = ?`, callerID).Scan(&allowed); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}
	if !allowed {
		return User{}, ErrForbidden
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE id = ?`, id).Scan(&n); err != nil {
		return User{}, err
	}
	if n == 0 {
		return User{}, ErrNotFound
	}
	if in.Admin != nil {
		if _, err := tx.Exec(`UPDATE users SET is_admin = ? WHERE id = ?`, *in.Admin, id); err != nil {
			return User{}, err
		}
	}
	if in.Disabled != nil {
		if _, err := tx.Exec(`UPDATE users SET disabled = ? WHERE id = ?`, *in.Disabled, id); err != nil {
			return User{}, err
		}
		if *in.Disabled {
			for _, q := range []string{`DELETE FROM sessions WHERE user_id = ?`, `DELETE FROM devices WHERE user_id = ?`} {
				if _, err := tx.Exec(q, id); err != nil {
					return User{}, err
				}
			}
		}
	}
	if in.QuotaMB.Set {
		var quota any
		if !in.QuotaMB.Null {
			quota = in.QuotaMB.Value
		}
		if _, err := tx.Exec(`UPDATE users SET quota_mb = ? WHERE id = ?`, quota, id); err != nil {
			return User{}, err
		}
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0`).Scan(&n); err != nil {
		return User{}, err
	}
	if n == 0 {
		return User{}, ErrLastAdmin
	}
	u, err := scanUser(tx.QueryRow(userSelect+` WHERE u.id = ?`, id))
	if err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}

// OwnedVault is a vault that deleting its owner's account deletes.
type OwnedVault struct {
	ID string `json:"id"`
	// EncName is the name as the owner's app encrypted it.
	EncName string `json:"encName"`
	// Members counts the vault's other members, pending ones included,
	// who lose its server copy.
	Members int `json:"members"`
}

// DeletePreview says what deleting an account removes.
type DeletePreview struct {
	OwnedVaults []OwnedVault `json:"ownedVaults"`
	// Memberships counts the account's places in vaults of others, pending
	// ones included. Those vaults stay.
	Memberships int `json:"memberships"`
	Devices     int `json:"devices"`
}

// DeletePreview reads, in one transaction, what DeleteUser would remove.
func (s *Service) DeletePreview(ctx context.Context, id string) (DeletePreview, error) {
	out := DeletePreview{OwnedVaults: []OwnedVault{}}
	tx, err := s.st.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE id = ?`, id).Scan(&n); err != nil {
		return out, err
	}
	if n == 0 {
		return out, ErrNotFound
	}
	rows, err := tx.Query(`SELECT v.id, v.enc_name, (SELECT COUNT(*) FROM members m WHERE m.vault_id = v.id AND m.user_id <> v.owner_id)
		FROM vaults v WHERE v.owner_id = ? ORDER BY v.created, v.id`, id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var v OwnedVault
		if err := rows.Scan(&v.ID, &v.EncName, &v.Members); err != nil {
			return out, err
		}
		out.OwnedVaults = append(out.OwnedVaults, v)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	err = tx.QueryRow(`SELECT (SELECT COUNT(*) FROM members m JOIN vaults v ON v.id = m.vault_id WHERE m.user_id = ? AND v.owner_id <> m.user_id),
		(SELECT COUNT(*) FROM devices WHERE user_id = ?)`, id, id).Scan(&out.Memberships, &out.Devices)
	return out, err
}

// BlobFile names the file of a stored blob.
type BlobFile struct{ Vault, ID string }

// Deleted is what DeleteUser removed from the database.
type Deleted struct {
	// Vaults are the account's owned vaults.
	Vaults []string
	// Files are the blob files of those vaults, for the caller to remove
	// from disk now that their rows are gone.
	Files []BlobFile
}

// DeleteUser deletes an account for an admin, who confirms it with the
// account's email. In one transaction it deletes the vaults the account
// owns with everything in them (their restore heads too, which have no
// foreign key), its member rows, envelopes, grants, key-change requests and
// accepted invites in vaults of others, its sessions, devices, keyring and
// reset tokens, marks the sign-up code it used as used by a deleted
// account (it stays spent), and deletes the account,
// whose email is then free. The membership chains of other vaults keep
// their records naming it: they are signed history. No other account's
// byte counter changes: the deleted vaults' bytes were counted against
// their owner only, whose row goes. It refuses the
// caller's own account and the last enabled admin. The caller must remove
// the returned files and close the account's connections after.
func (s *Service) DeleteUser(ctx context.Context, callerID, id, confirmEmail string) (Deleted, error) {
	var out Deleted
	if id == callerID {
		return out, ErrSelf
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var allowed bool
	if err := tx.QueryRow(`SELECT is_admin = 1 AND disabled = 0 FROM users WHERE id = ?`, callerID).Scan(&allowed); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if !allowed {
		return out, ErrForbidden
	}
	var email string
	err = tx.QueryRow(`SELECT email FROM users WHERE id = ?`, id).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if strings.ToLower(strings.TrimSpace(confirmEmail)) != email {
		return out, ErrBadRequest
	}
	rows, err := tx.Query(`SELECT b.vault_id, b.id FROM blobs b JOIN vaults v ON v.id = b.vault_id WHERE v.owner_id = ? ORDER BY b.vault_id, b.id`, id)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var f BlobFile
		if err := rows.Scan(&f.Vault, &f.ID); err != nil {
			rows.Close()
			return out, err
		}
		out.Files = append(out.Files, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.Query(`SELECT id FROM vaults WHERE owner_id = ? ORDER BY id`, id)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return out, err
		}
		out.Vaults = append(out.Vaults, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	for _, v := range out.Vaults {
		// The vault's other rows go with it by their foreign keys.
		for _, q := range []string{
			`DELETE FROM restore_heads WHERE vault_id = ?`,
			`DELETE FROM blobs WHERE vault_id = ?`,
			`DELETE FROM vaults WHERE id = ?`,
		} {
			if _, err := tx.Exec(q, v); err != nil {
				return out, err
			}
		}
	}
	for _, q := range []string{
		`DELETE FROM members WHERE user_id = ?`,
		`DELETE FROM envelopes WHERE user_id = ?`,
		`DELETE FROM grants WHERE user_id = ?`,
		`DELETE FROM key_changes WHERE user_id = ?`,
		`DELETE FROM invites WHERE accepted_user = ?`,
		`DELETE FROM sessions WHERE user_id = ?`,
		`DELETE FROM devices WHERE user_id = ?`,
		`DELETE FROM keyrings WHERE user_id = ?`,
		`DELETE FROM reset_tokens WHERE user_id = ?`,
		`UPDATE signup_codes SET used_by = '` + UsedByDeleted + `' WHERE used_by = ?`,
		`DELETE FROM users WHERE id = ?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return out, err
		}
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0`).Scan(&n); err != nil {
		return out, err
	}
	if n == 0 {
		return out, ErrLastAdmin
	}
	return out, tx.Commit()
}

// MakeAdmin makes the account with this email an enabled admin, for an
// operator locked out of the admin section. It reports whether the account
// was disabled.
func (s *Service) MakeAdmin(ctx context.Context, email string) (wasDisabled bool, err error) {
	email = strings.ToLower(strings.TrimSpace(email))
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`SELECT disabled FROM users WHERE email = ?`, email).Scan(&wasDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE users SET is_admin = 1, disabled = 0 WHERE email = ?`, email); err != nil {
		return false, err
	}
	return wasDisabled, tx.Commit()
}

// UsedByDeleted is what a sign-up code's used_by holds once the account
// that used it was deleted: not NULL, so the code stays spent, and never an
// account id (those are 22 characters).
const UsedByDeleted = "deleted"

// NewCode is a freshly created sign-up code, the only time it is shown.
type NewCode struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expiresAt"`
}

// Code is one entry of the sign-up codes list, without the code.
type Code struct {
	ID        string `json:"id"`
	Note      string `json:"note"`
	Created   int64  `json:"created"`
	ExpiresAt int64  `json:"expiresAt"`
	// UsedBy is the account that signed up with the code, nil while unused,
	// or UsedByDeleted once that account was deleted.
	UsedBy *string `json:"usedBy"`
	// UsedByDeleted says the account that used the code was deleted.
	UsedByDeleted bool `json:"usedByDeleted,omitempty"`
}

// CreateSignupCode makes a single-use sign-up code that lasts days (0 means
// the default). Only its hash is stored.
func (s *Service) CreateSignupCode(note string, days int) (NewCode, error) {
	if days == 0 {
		days = DefaultCodeDays
	}
	if days < 1 || days > MaxCodeDays || len(note) > maxNote || !utf8.ValidString(note) {
		return NewCode{}, ErrBadRequest
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return NewCode{}, err
	}
	now := store.Now()
	c := NewCode{ID: ids.New(), Code: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), ExpiresAt: now + int64(days)*dayMs}
	if _, err := s.st.DB.Exec(`INSERT INTO signup_codes (id, code_hash, note, created, expires_at) VALUES (?,?,?,?,?)`,
		c.ID, secret.SignupCodeHash(c.Code), note, now, c.ExpiresAt); err != nil {
		return NewCode{}, err
	}
	return c, nil
}

// SignupCodes lists every sign-up code, newest first.
func (s *Service) SignupCodes() ([]Code, error) {
	rows, err := s.st.DB.Query(`SELECT id, note, created, expires_at, used_by FROM signup_codes ORDER BY created DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Code{}
	for rows.Next() {
		var c Code
		var used sql.NullString
		if err := rows.Scan(&c.ID, &c.Note, &c.Created, &c.ExpiresAt, &used); err != nil {
			return nil, err
		}
		if used.Valid {
			c.UsedBy = &used.String
			c.UsedByDeleted = used.String == UsedByDeleted
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteSignupCode removes a sign-up code, used or not.
func (s *Service) DeleteSignupCode(id string) error {
	res, err := s.st.DB.Exec(`DELETE FROM signup_codes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// Stats are the server's totals for the admin section.
type Stats struct {
	Users       int   `json:"users"`
	Vaults      int   `json:"vaults"`
	StoredBytes int64 `json:"storedBytes"`
	Blobs       int   `json:"blobs"`
	// LastHousekeeping is the latest housekeeping report, null before the
	// first run.
	LastHousekeeping json.RawMessage `json:"lastHousekeeping"`
	Backup           BackupState     `json:"backup"`
}

// Stats counts accounts, vaults and blobs, and reads the latest
// housekeeping report.
func (s *Service) Stats() (Stats, error) {
	var out Stats
	if err := s.st.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM vaults), (SELECT COALESCE(SUM(size), 0) FROM blobs), (SELECT COUNT(*) FROM blobs)`).
		Scan(&out.Users, &out.Vaults, &out.StoredBytes, &out.Blobs); err != nil {
		return Stats{}, err
	}
	last, err := s.st.Setting(KeyHousekeepingLast)
	if err != nil {
		return Stats{}, err
	}
	if last != "" && json.Valid([]byte(last)) {
		out.LastHousekeeping = json.RawMessage(last)
	}
	if out.Backup, err = s.Backup(time.Now()); err != nil {
		return Stats{}, err
	}
	return out, nil
}
