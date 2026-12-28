// Package auth implements accounts, sessions and devices on top of the store.
package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tessera-notes/tessera-server/internal/ids"
	"github.com/tessera-notes/tessera-server/internal/secret"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// Errors map to protocol error codes.
var (
	ErrSetupCodeRequired = errors.New("setup_code_required")
	ErrSignupClosed      = errors.New("signup_closed")
	ErrEmailTaken        = errors.New("email_taken")
	ErrBadCredentials    = errors.New("bad_credentials")
	ErrRateLimited       = errors.New("rate_limited")
	ErrRevoked           = errors.New("session_revoked")
	ErrNotFound          = errors.New("not_found")
	ErrAlreadySet        = errors.New("already_set")
	// ErrStale: the keyring sent with a key replacement is not the next
	// version of the stored one.
	ErrStale = errors.New("stale")
	// ErrBadSignupCode: invite-only sign-up without a valid sign-up code or
	// open vault invite.
	ErrBadSignupCode = errors.New("bad_signup_code")
	// ErrAccountDisabled: an admin disabled the account. Only said to
	// someone who proved they know the password.
	ErrAccountDisabled = errors.New("account_disabled")
	// ErrRecoveryChanged: the recovery words being confirmed are not the
	// account's current ones.
	ErrRecoveryChanged = errors.New("recovery_changed")
)

// KDF describes the client's password derivation parameters.
type KDF struct {
	Alg    string `json:"alg"`
	MemKiB int    `json:"memKiB"`
	Ops    int    `json:"ops"`
	Par    int    `json:"par"`
}

// DefaultKDF is what prelogin answers for unknown emails and new accounts.
var DefaultKDF = KDF{Alg: "argon2id13", MemKiB: 65536, Ops: 3, Par: 1}

// Device names the client device at sign-up and login.
type Device struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
}

// SignupInput carries the sign-up fields; binary fields are base64url.
type SignupInput struct {
	Email              string `json:"email"`
	KdfSalt            string `json:"kdfSalt"`
	Kdf                KDF    `json:"kdf"`
	AuthKey            string `json:"authKey"`
	BoxPublic          string `json:"boxPublic"`
	SignPublic         string `json:"signPublic"`
	EncPrivateMaster   string `json:"encPrivateMaster"`
	EncPrivateRecovery string `json:"encPrivateRecovery"`
	RecoveryAuth       string `json:"recoveryAuth"`
	// The next-key fields are all present or all absent.
	NextSignHash       string `json:"nextSignHash"`
	EncNextKey         string `json:"encNextKey"`
	EncNextKeyRecovery string `json:"encNextKeyRecovery"`
	SetupCode          string `json:"setupCode"`
	// In invite-only mode a sign-up needs a sign-up code or the id of an
	// open vault invite. An invite admits one sign-up and stays open for
	// joining the vault.
	SignupCode string `json:"signupCode"`
	InviteID   string `json:"inviteId"`
	Device     Device `json:"device"`
	// RecoveryConfirmed: the user says the recovery words are saved.
	RecoveryConfirmed bool `json:"recoveryConfirmed"`
}

// Session is an authenticated device session.
type Session struct {
	Token    string `json:"token"`
	UserID   string `json:"userId"`
	DeviceID string `json:"deviceId"`
	// IP is the address of the request, for rate limits.
	IP string `json:"-"`
}

// User is the public view of an account.
type User struct {
	UserID     string `json:"userId"`
	Email      string `json:"email"`
	IsAdmin    bool   `json:"isAdmin"`
	BoxPublic  string `json:"boxPublic"`
	SignPublic string `json:"signPublic"`
	// NextSignHash is the hash of the committed next sign key, "" when none.
	NextSignHash string `json:"nextSignHash"`
	// RecoveryConfirmed: the user said the current recovery words are saved.
	RecoveryConfirmed bool `json:"recoveryConfirmed"`
}

// Service implements the account operations.
type Service struct {
	st         *store.Store
	signupMode func() string
	limiter    *limiter
	// afterVerify, when set by a test, runs between a password check and
	// the transaction that depends on it.
	afterVerify func()
}

// New creates the service. signupMode returns "open", "invite" or "closed".
func New(st *store.Store, signupMode func() string) *Service {
	return &Service{st: st, signupMode: signupMode, limiter: newLimiter(10, time.Minute)}
}

// ValidationError marks malformed input (400 bad_request).
type ValidationError struct{ Field string }

func (e ValidationError) Error() string { return "bad_request: " + e.Field }

// decodeLen reports whether s is base64url of n bytes; n == 0 means any
// non-empty value up to 4096 bytes.
func decodeLen(s string, n int) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if n == 0 {
		return err == nil && len(b) > 0 && len(b) <= 4096
	}
	return err == nil && len(b) == n
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func validDevice(d Device) bool {
	return d.Name != "" && len(d.Name) <= 100 && d.Platform != "" && len(d.Platform) <= 32
}

func (in *SignupInput) validate() error {
	in.Email = normEmail(in.Email)
	switch {
	case len(in.Email) < 3 || len(in.Email) > 254 || !strings.Contains(in.Email, "@"):
		return ValidationError{"email"}
	case !decodeLen(in.KdfSalt, 16):
		return ValidationError{"kdfSalt"}
	case in.Kdf.Alg != "argon2id13" || in.Kdf.MemKiB < 65536 || in.Kdf.Ops < 3 || in.Kdf.Par < 1:
		return ValidationError{"kdf"}
	case !decodeLen(in.AuthKey, 32):
		return ValidationError{"authKey"}
	case !decodeLen(in.BoxPublic, 32):
		return ValidationError{"boxPublic"}
	case !decodeLen(in.SignPublic, 32):
		return ValidationError{"signPublic"}
	case !decodeLen(in.EncPrivateMaster, 0):
		return ValidationError{"encPrivateMaster"}
	case !decodeLen(in.EncPrivateRecovery, 0):
		return ValidationError{"encPrivateRecovery"}
	case !decodeLen(in.RecoveryAuth, 32):
		return ValidationError{"recoveryAuth"}
	case !validDevice(in.Device):
		return ValidationError{"device"}
	case len(in.SignupCode) > 100:
		return ValidationError{"signupCode"}
	case len(in.InviteID) > 100:
		return ValidationError{"inviteId"}
	}
	if in.NextSignHash == "" && in.EncNextKey == "" && in.EncNextKeyRecovery == "" {
		return nil
	}
	switch {
	case !decodeLen(in.NextSignHash, 32):
		return ValidationError{"nextSignHash"}
	case !decodeLen(in.EncNextKey, 0):
		return ValidationError{"encNextKey"}
	case !decodeLen(in.EncNextKeyRecovery, 0):
		return ValidationError{"encNextKeyRecovery"}
	}
	return nil
}

// Signup creates an account and its first device session. Refused attempts
// count against the rate limit of ip, which bounds guesses of the setup code.
func (s *Service) Signup(ctx context.Context, ip string, in SignupInput) (_ Session, _ bool, err error) {
	if err := in.validate(); err != nil {
		return Session{}, false, err
	}
	at, ok := s.limiter.reserve(ipKey(ip))
	if !ok {
		return Session{}, false, ErrRateLimited
	}
	defer func() {
		if err == nil {
			s.limiter.release(ipKey(ip), at)
		}
	}()
	n, err := s.st.UserCount()
	if err != nil {
		return Session{}, false, err
	}
	first, mode := n == 0, s.signupMode()
	if first {
		if in.SetupCode == "" || !s.st.CheckSetupCode(in.SetupCode) {
			return Session{}, false, ErrSetupCodeRequired
		}
	} else if mode != "open" && mode != "invite" {
		return Session{}, false, ErrSignupClosed
	}
	// A sign-up without a usable code or invite stops here, before the slow
	// hashing, so strangers cannot make the server do it. The transaction
	// checks again.
	if !first && mode == "invite" {
		if ok, err := mayBeAdmitted(s.st.DB, in, store.Now()); err != nil {
			return Session{}, false, err
		} else if !ok {
			return Session{}, false, ErrBadSignupCode
		}
	}
	authKey, _ := base64.RawURLEncoding.DecodeString(in.AuthKey)
	recovery, _ := base64.RawURLEncoding.DecodeString(in.RecoveryAuth)
	authHash, recoveryHash := secret.Hash(authKey), secret.Hash(recovery)
	kdf, _ := json.Marshal(in.Kdf)

	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return Session{}, false, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return Session{}, false, err
	}
	if (count == 0) != first {
		// Another sign-up won the race for the first account.
		return Session{}, false, ErrSetupCodeRequired
	}
	userID, now := ids.New(), store.Now()
	// Checked before the email, so that without a code nobody learns which
	// emails have accounts.
	if !first && mode == "invite" {
		if err := admit(tx, in, userID, now); err != nil {
			return Session{}, false, err
		}
	}
	var taken int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE email = ?`, in.Email).Scan(&taken); err != nil {
		return Session{}, false, err
	}
	if taken > 0 {
		return Session{}, false, ErrEmailTaken
	}
	if _, err := tx.Exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, next_sign_hash, enc_next_key, enc_next_key_recovery, is_admin, created, recovery_confirmed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		userID, in.Email, in.KdfSalt, string(kdf), authHash, in.BoxPublic, in.SignPublic, in.EncPrivateMaster, in.EncPrivateRecovery, recoveryHash, in.NextSignHash, in.EncNextKey, in.EncNextKeyRecovery, first, now, confirmedAt(in.RecoveryConfirmed)); err != nil {
		return Session{}, false, err
	}
	if first {
		if _, err := tx.Exec(`DELETE FROM settings WHERE key = 'setup_code_hash'`); err != nil {
			return Session{}, false, err
		}
	}
	sess, err := newSession(tx, userID, in.Device)
	if err != nil {
		return Session{}, false, err
	}
	return sess, first, tx.Commit()
}

// mayBeAdmitted is the quick check of an invite-only sign-up, before any
// slow hashing: whether its invite or sign-up code (compared by SHA-256)
// could admit it now. admit decides, inside the transaction.
func mayBeAdmitted(db *sql.DB, in SignupInput, now int64) (bool, error) {
	var n int
	if ids.Valid(in.InviteID) {
		if err := db.QueryRow(`SELECT COUNT(*) FROM invites WHERE id = ? AND status = 'open' AND expires_at > ? AND signup_user IS NULL
			AND EXISTS (SELECT 1 FROM vaults v JOIN users u ON u.id = v.owner_id WHERE v.id = invites.vault_id AND u.disabled = 0)`, in.InviteID, now).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	if strings.TrimSpace(in.SignupCode) == "" {
		return false, nil
	}
	err := db.QueryRow(`SELECT COUNT(*) FROM signup_codes WHERE code_hash = ? AND used_by IS NULL AND expires_at > ?`, secret.SignupCodeHash(in.SignupCode), now).Scan(&n)
	return n > 0, err
}

// admit lets an invite-only sign-up through by recording userID on an open,
// unexpired invite to a vault of an enabled owner that has admitted nobody
// yet (the invite stays open for joining the vault), or else by spending an
// unused, unexpired sign-up code on userID.
func admit(tx *sql.Tx, in SignupInput, userID string, now int64) error {
	if ids.Valid(in.InviteID) {
		res, err := tx.Exec(`UPDATE invites SET signup_user = ? WHERE id = ? AND status = 'open' AND expires_at > ? AND signup_user IS NULL
			AND EXISTS (SELECT 1 FROM vaults v JOIN users u ON u.id = v.owner_id WHERE v.id = invites.vault_id AND u.disabled = 0)`, userID, in.InviteID, now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	if strings.TrimSpace(in.SignupCode) == "" {
		return ErrBadSignupCode
	}
	res, err := tx.Exec(`UPDATE signup_codes SET used_by = ? WHERE code_hash = ? AND used_by IS NULL AND expires_at > ?`, userID, secret.SignupCodeHash(in.SignupCode), now)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrBadSignupCode
	}
	return err
}

func newSession(tx *sql.Tx, userID string, d Device) (Session, error) {
	sess := Session{Token: ids.Random(32), UserID: userID, DeviceID: ids.New()}
	now := store.Now()
	if _, err := tx.Exec(`INSERT INTO devices (id, user_id, name, platform, created, last_seen) VALUES (?,?,?,?,?,?)`, sess.DeviceID, userID, d.Name, d.Platform, now, now); err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(`INSERT INTO sessions (token_hash, user_id, device_id, created, last_seen) VALUES (?,?,?,?,?)`, secret.TokenHash(sess.Token), userID, sess.DeviceID, now, now); err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(`UPDATE users SET last_seen = ? WHERE id = ?`, now, userID); err != nil {
		return Session{}, err
	}
	return sess, nil
}

// Prelogin returns the KDF salt and parameters for an email; unknown emails
// get a stable fake salt.
func (s *Service) Prelogin(email string) (string, KDF, error) {
	email = normEmail(email)
	var salt, params string
	err := s.st.DB.QueryRow(`SELECT kdf_salt, kdf_params FROM users WHERE email = ?`, email).Scan(&salt, &params)
	if errors.Is(err, sql.ErrNoRows) {
		mac := hmac.New(sha256.New, s.st.ServerSecret())
		mac.Write([]byte(email))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]), DefaultKDF, nil
	}
	if err != nil {
		return "", KDF{}, err
	}
	var kdf KDF
	if err := json.Unmarshal([]byte(params), &kdf); err != nil {
		return "", KDF{}, err
	}
	return salt, kdf, nil
}

// LoginResult is what a successful login returns.
type LoginResult struct {
	Session
	EncPrivateMaster string `json:"encPrivateMaster"`
	BoxPublic        string `json:"boxPublic"`
	SignPublic       string `json:"signPublic"`
	EncPreviousKeys  string `json:"encPreviousKeys"`
}

// Login checks the client's authKey and opens a new device session.
func (s *Service) Login(ctx context.Context, ip, email, authKeyB64 string, d Device) (LoginResult, error) {
	email = normEmail(email)
	if !validDevice(d) {
		return LoginResult{}, ValidationError{"device"}
	}
	authKey, err := base64.RawURLEncoding.DecodeString(authKeyB64)
	if err != nil {
		authKey = nil
	}
	var res LoginResult
	var hash string
	err = s.st.DB.QueryRow(`SELECT id, auth_hash, enc_private_master, box_public, sign_public, enc_previous_keys FROM users WHERE email = ?`, email).
		Scan(&res.UserID, &hash, &res.EncPrivateMaster, &res.BoxPublic, &res.SignPublic, &res.EncPreviousKeys)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return LoginResult{}, err
	}
	// Verify runs Argon2id even for unknown emails so timing matches.
	if err := s.verify(ip, email, authKey, hash); err != nil {
		return LoginResult{}, err
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	// A password change or key replacement may have committed since.
	tx, err := s.beginAsUser(ctx, Session{UserID: res.UserID}, hash)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	sess, err := newSession(tx, res.UserID, d)
	if err != nil {
		return LoginResult{}, err
	}
	res.Session = sess
	return res, tx.Commit()
}

// Authenticate resolves a token to its session and marks it seen. Sessions
// of disabled accounts count as revoked.
func (s *Service) Authenticate(token string) (Session, error) {
	h := secret.TokenHash(token)
	sess := Session{Token: token}
	err := s.st.DB.QueryRow(`SELECT s.user_id, s.device_id FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND u.disabled = 0`, h).Scan(&sess.UserID, &sess.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrRevoked
	}
	if err != nil {
		return Session{}, err
	}
	now := store.Now()
	_, _ = s.st.DB.Exec(`UPDATE devices SET last_seen = ? WHERE id = ? AND last_seen < ?`, now, sess.DeviceID, now-30_000)
	// The account's own time, for the admin list, is written at most once
	// a minute.
	_, _ = s.st.DB.Exec(`UPDATE users SET last_seen = ? WHERE id = ? AND last_seen < ?`, now, sess.UserID, now-60_000)
	return sess, nil
}

// Logout ends a session and removes its device.
func (s *Service) Logout(sess Session) error {
	_, err := s.st.DB.Exec(`DELETE FROM devices WHERE id = ? AND user_id = ?`, sess.DeviceID, sess.UserID)
	return err
}

// verify checks authKey against hash under the rate limits of email and of
// the client's address. The attempt is counted before the slow check, so
// parallel guesses cannot pass a limit together, and given back when the key
// turns out to be right.
func (s *Service) verify(ip, email string, authKey []byte, hash string) error {
	byEmail, ok := s.limiter.reserve(emailKey(email))
	if !ok {
		return ErrRateLimited
	}
	byIP, ok := s.limiter.reserve(ipKey(ip))
	if !ok {
		s.limiter.release(emailKey(email), byEmail)
		return ErrRateLimited
	}
	if !secret.Verify(authKey, hash) {
		return ErrBadCredentials
	}
	s.limiter.release(emailKey(email), byEmail)
	s.limiter.release(ipKey(ip), byIP)
	return nil
}

// The limiter keys of an account and of a client address.
func emailKey(email string) string { return "email:" + email }

func ipKey(ip string) string { return "ip:" + ip }

// checkPassword verifies the signed-in user's authKey under the login rate
// limits and returns the stored hash it matched. A write that depends on the
// check must still find that hash inside its transaction.
func (s *Service) checkPassword(sess Session, authKeyB64 string) (string, error) {
	var email, hash string
	if err := s.st.DB.QueryRow(`SELECT email, auth_hash FROM users WHERE id = ?`, sess.UserID).Scan(&email, &hash); err != nil {
		return "", err
	}
	authKey, err := base64.RawURLEncoding.DecodeString(authKeyB64)
	if err != nil {
		authKey = nil
	}
	if err := s.verify(sess.IP, email, authKey, hash); err != nil {
		return "", err
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	return hash, nil
}

// beginAsUser opens a transaction and fails with ErrBadCredentials when the
// password changed since hash was read, and with ErrAccountDisabled when the
// account is disabled.
func (s *Service) beginAsUser(ctx context.Context, sess Session, hash string) (*sql.Tx, error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	var current string
	var disabled bool
	if err := tx.QueryRow(`SELECT auth_hash, disabled FROM users WHERE id = ?`, sess.UserID).Scan(&current, &disabled); err != nil {
		tx.Rollback()
		return nil, err
	}
	if current != hash {
		tx.Rollback()
		return nil, ErrBadCredentials
	}
	if disabled {
		tx.Rollback()
		return nil, ErrAccountDisabled
	}
	return tx, nil
}

func signOutOthers(tx *sql.Tx, sess Session) error {
	// Sessions go with their devices.
	_, err := tx.Exec(`DELETE FROM devices WHERE user_id = ? AND id != ?`, sess.UserID, sess.DeviceID)
	return err
}

// PasswordInput is the password change request. The next key and previous
// keys are wrapped under the password, so each is required exactly when the
// account has one.
type PasswordInput struct {
	AuthKey             string `json:"authKey"`
	NewKdfSalt          string `json:"newKdfSalt"`
	NewAuthKey          string `json:"newAuthKey"`
	NewEncPrivateMaster string `json:"newEncPrivateMaster"`
	NewEncNextKey       string `json:"newEncNextKey"`
	NewEncPreviousKeys  string `json:"newEncPreviousKeys"`
}

// rewrapped reports whether next is a valid replacement for stored: a blob
// where the account has one, nothing where it has none.
func rewrapped(stored, next string) bool {
	if stored == "" {
		return next == ""
	}
	return decodeLen(next, 0)
}

// ChangePassword replaces the auth key and the wrapped private keys and signs
// out every other device of the user.
func (s *Service) ChangePassword(ctx context.Context, sess Session, in PasswordInput) error {
	if !decodeLen(in.NewKdfSalt, 16) || !decodeLen(in.NewAuthKey, 32) || !decodeLen(in.NewEncPrivateMaster, 0) {
		return ValidationError{"password"}
	}
	hash, err := s.checkPassword(sess, in.AuthKey)
	if err != nil {
		return err
	}
	newKey, _ := base64.RawURLEncoding.DecodeString(in.NewAuthKey)
	newHash := secret.Hash(newKey)
	tx, err := s.beginAsUser(ctx, sess, hash)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var nextKey, previousKeys string
	if err := tx.QueryRow(`SELECT enc_next_key, enc_previous_keys FROM users WHERE id = ?`, sess.UserID).Scan(&nextKey, &previousKeys); err != nil {
		return err
	}
	if !rewrapped(nextKey, in.NewEncNextKey) {
		return ValidationError{"newEncNextKey"}
	}
	if !rewrapped(previousKeys, in.NewEncPreviousKeys) {
		return ValidationError{"newEncPreviousKeys"}
	}
	if _, err := tx.Exec(`UPDATE users SET kdf_salt = ?, auth_hash = ?, enc_private_master = ?, enc_next_key = ?, enc_previous_keys = ? WHERE id = ?`,
		in.NewKdfSalt, newHash, in.NewEncPrivateMaster, in.NewEncNextKey, in.NewEncPreviousKeys, sess.UserID); err != nil {
		return err
	}
	if err := signOutOthers(tx, sess); err != nil {
		return err
	}
	return tx.Commit()
}

// SecretsResult holds the wrapped keys that need the password again.
type SecretsResult struct {
	EncNextKey      string `json:"encNextKey"`
	EncPreviousKeys string `json:"encPreviousKeys"`
}

// Secrets returns the wrapped next key and previous keys.
func (s *Service) Secrets(ctx context.Context, sess Session, authKey string) (SecretsResult, error) {
	hash, err := s.checkPassword(sess, authKey)
	if err != nil {
		return SecretsResult{}, err
	}
	tx, err := s.beginAsUser(ctx, sess, hash)
	if err != nil {
		return SecretsResult{}, err
	}
	defer tx.Rollback()
	var res SecretsResult
	err = tx.QueryRow(`SELECT enc_next_key, enc_previous_keys FROM users WHERE id = ?`, sess.UserID).Scan(&res.EncNextKey, &res.EncPreviousKeys)
	return res, err
}

// NextKeyInput commits a next key for an account that has none.
type NextKeyInput struct {
	AuthKey      string `json:"authKey"`
	NextSignHash string `json:"nextSignHash"`
	EncNextKey   string `json:"encNextKey"`
}

// SetNextKey stores the first next key of an account.
func (s *Service) SetNextKey(ctx context.Context, sess Session, in NextKeyInput) error {
	if !decodeLen(in.NextSignHash, 32) {
		return ValidationError{"nextSignHash"}
	}
	if !decodeLen(in.EncNextKey, 0) {
		return ValidationError{"encNextKey"}
	}
	hash, err := s.checkPassword(sess, in.AuthKey)
	if err != nil {
		return err
	}
	tx, err := s.beginAsUser(ctx, sess, hash)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET next_sign_hash = ?, enc_next_key = ? WHERE id = ? AND next_sign_hash = ''`, in.NextSignHash, in.EncNextKey, sess.UserID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAlreadySet
	}
	return tx.Commit()
}

// KeysInput replaces the account keys and the password together.
type KeysInput struct {
	AuthKey                 string `json:"authKey"`
	NewKdfSalt              string `json:"newKdfSalt"`
	NewAuthKey              string `json:"newAuthKey"`
	BoxPublic               string `json:"boxPublic"`
	SignPublic              string `json:"signPublic"`
	EncPrivateMaster        string `json:"encPrivateMaster"`
	EncPrivateRecovery      string `json:"encPrivateRecovery"`
	RecoveryAuth            string `json:"recoveryAuth"`
	NextSignHash            string `json:"nextSignHash"`
	EncNextKey              string `json:"encNextKey"`
	EncNextKeyRecovery      string `json:"encNextKeyRecovery"`
	EncPreviousKeys         string `json:"encPreviousKeys"`
	EncPreviousKeysRecovery string `json:"encPreviousKeysRecovery"`
	// Keyring is the user's keyring re-encrypted for the new keys, stored
	// with them. Required when the user has a keyring.
	Keyring *KeyringInput `json:"keyring,omitempty"`
	// RecoveryConfirmed: the user says the new recovery words are saved.
	RecoveryConfirmed bool `json:"recoveryConfirmed"`
}

// KeyringInput is a keyring version to store; the server never parses it.
type KeyringInput struct {
	Version int64  `json:"version"`
	Data    string `json:"data"`
}

// MaxKeyring is the most opaque keyring data, decoded, a user may store:
// the same limit as PUT /me/keyring.
const MaxKeyring = 1 << 20

func (in *KeysInput) validate() error {
	switch {
	case !decodeLen(in.NewKdfSalt, 16):
		return ValidationError{"newKdfSalt"}
	case !decodeLen(in.NewAuthKey, 32):
		return ValidationError{"newAuthKey"}
	case !decodeLen(in.BoxPublic, 32):
		return ValidationError{"boxPublic"}
	case !decodeLen(in.SignPublic, 32):
		return ValidationError{"signPublic"}
	case !decodeLen(in.EncPrivateMaster, 0):
		return ValidationError{"encPrivateMaster"}
	case !decodeLen(in.EncPrivateRecovery, 0):
		return ValidationError{"encPrivateRecovery"}
	case !decodeLen(in.RecoveryAuth, 32):
		return ValidationError{"recoveryAuth"}
	case !decodeLen(in.NextSignHash, 32):
		return ValidationError{"nextSignHash"}
	case !decodeLen(in.EncNextKey, 0):
		return ValidationError{"encNextKey"}
	case !decodeLen(in.EncNextKeyRecovery, 0):
		return ValidationError{"encNextKeyRecovery"}
	case !decodeLen(in.EncPreviousKeys, 0):
		return ValidationError{"encPreviousKeys"}
	case !decodeLen(in.EncPreviousKeysRecovery, 0):
		return ValidationError{"encPreviousKeysRecovery"}
	}
	if k := in.Keyring; k != nil {
		if k.Version < 1 || base64.RawURLEncoding.DecodedLen(len(k.Data)) > MaxKeyring+2 {
			return ValidationError{"keyring"}
		}
		if b, err := base64.RawURLEncoding.DecodeString(k.Data); err != nil || len(b) == 0 || len(b) > MaxKeyring {
			return ValidationError{"keyring"}
		}
	}
	return nil
}

// ReplaceKeys replaces every key and the password in one step and signs out
// every other device of the user. The keyring, encrypted for the old keys,
// is replaced in the same step by the one sent, which must be the next
// version of the stored one (ErrStale otherwise, and nothing changes). A
// user with a keyring must send one: the old one would no longer open.
func (s *Service) ReplaceKeys(ctx context.Context, sess Session, in KeysInput) error {
	if err := in.validate(); err != nil {
		return err
	}
	hash, err := s.checkPassword(sess, in.AuthKey)
	if err != nil {
		return err
	}
	current, _ := base64.RawURLEncoding.DecodeString(in.AuthKey)
	newKey, _ := base64.RawURLEncoding.DecodeString(in.NewAuthKey)
	if bytes.Equal(current, newKey) {
		return ValidationError{"newAuthKey"}
	}
	recovery, _ := base64.RawURLEncoding.DecodeString(in.RecoveryAuth)
	newHash, recoveryHash := secret.Hash(newKey), secret.Hash(recovery)
	tx, err := s.beginAsUser(ctx, sess, hash)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET kdf_salt = ?, auth_hash = ?, box_public = ?, sign_public = ?, enc_private_master = ?, enc_private_recovery = ?, recovery_auth_hash = ?,
		next_sign_hash = ?, enc_next_key = ?, enc_next_key_recovery = ?, enc_previous_keys = ?, enc_previous_keys_recovery = ?, recovery_confirmed_at = ? WHERE id = ?`,
		in.NewKdfSalt, newHash, in.BoxPublic, in.SignPublic, in.EncPrivateMaster, in.EncPrivateRecovery, recoveryHash,
		in.NextSignHash, in.EncNextKey, in.EncNextKeyRecovery, in.EncPreviousKeys, in.EncPreviousKeysRecovery, confirmedAt(in.RecoveryConfirmed), sess.UserID); err != nil {
		return err
	}
	var stored int64
	if err := tx.QueryRow(`SELECT version FROM keyrings WHERE user_id = ?`, sess.UserID).Scan(&stored); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if in.Keyring == nil {
		if stored != 0 {
			return ErrStale
		}
	} else {
		if in.Keyring.Version != stored+1 {
			return ErrStale
		}
		if _, err := tx.Exec(`INSERT INTO keyrings (user_id, version, data) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET version = excluded.version, data = excluded.data`,
			sess.UserID, in.Keyring.Version, in.Keyring.Data); err != nil {
			return err
		}
	}
	// A reset started with the old recovery words would store blobs of the
	// old keys.
	if _, err := tx.Exec(`DELETE FROM reset_tokens WHERE user_id = ?`, sess.UserID); err != nil {
		return err
	}
	if err := signOutOthers(tx, sess); err != nil {
		return err
	}
	return tx.Commit()
}

// confirmedAt is the stored recovery_confirmed_at: now, or NULL.
func confirmedAt(confirmed bool) any {
	if !confirmed {
		return nil
	}
	return store.Now()
}

// ConfirmRecovery records that the caller saved the recovery words that
// recoveryAuth comes from. ErrRecoveryChanged when they are not the current
// ones, as after new words were made on another device. Mismatches count
// under the login rate limits, so a session cannot keep Argon2id busy.
func (s *Service) ConfirmRecovery(ctx context.Context, sess Session, recoveryAuthB64 string) error {
	if !decodeLen(recoveryAuthB64, 32) {
		return ValidationError{"recoveryAuth"}
	}
	recovery, _ := base64.RawURLEncoding.DecodeString(recoveryAuthB64)
	var email, hash string
	if err := s.st.DB.QueryRowContext(ctx, `SELECT email, recovery_auth_hash FROM users WHERE id = ?`, sess.UserID).Scan(&email, &hash); err != nil {
		return err
	}
	if err := s.verify(sess.IP, email, recovery, hash); errors.Is(err, ErrBadCredentials) {
		return ErrRecoveryChanged
	} else if err != nil {
		return err
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	// The words may have been replaced during the slow check.
	res, err := s.st.DB.ExecContext(ctx, `UPDATE users SET recovery_confirmed_at = ? WHERE id = ? AND recovery_auth_hash = ?`, store.Now(), sess.UserID, hash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrRecoveryChanged
	}
	return err
}

// RecoveryInput replaces the recovery words. The next key and previous keys
// each need a recovery copy exactly when the account has one.
type RecoveryInput struct {
	AuthKey                 string `json:"authKey"`
	EncPrivateRecovery      string `json:"encPrivateRecovery"`
	RecoveryAuth            string `json:"recoveryAuth"`
	EncNextKeyRecovery      string `json:"encNextKeyRecovery"`
	EncPreviousKeysRecovery string `json:"encPreviousKeysRecovery"`
}

// ReplaceRecovery replaces every recovery copy and the recovery proof, so
// the old words stop working, and marks the new words as not yet saved.
func (s *Service) ReplaceRecovery(ctx context.Context, sess Session, in RecoveryInput) error {
	switch {
	case !decodeLen(in.EncPrivateRecovery, 0):
		return ValidationError{"encPrivateRecovery"}
	case !decodeLen(in.RecoveryAuth, 32):
		return ValidationError{"recoveryAuth"}
	}
	hash, err := s.checkPassword(sess, in.AuthKey)
	if err != nil {
		return err
	}
	recovery, _ := base64.RawURLEncoding.DecodeString(in.RecoveryAuth)
	recoveryHash := secret.Hash(recovery)
	tx, err := s.beginAsUser(ctx, sess, hash)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var nextKey, previousKeys string
	if err := tx.QueryRow(`SELECT enc_next_key, enc_previous_keys FROM users WHERE id = ?`, sess.UserID).Scan(&nextKey, &previousKeys); err != nil {
		return err
	}
	if !rewrapped(nextKey, in.EncNextKeyRecovery) {
		return ValidationError{"encNextKeyRecovery"}
	}
	if !rewrapped(previousKeys, in.EncPreviousKeysRecovery) {
		return ValidationError{"encPreviousKeysRecovery"}
	}
	if _, err := tx.Exec(`UPDATE users SET enc_private_recovery = ?, recovery_auth_hash = ?, enc_next_key_recovery = ?, enc_previous_keys_recovery = ?, recovery_confirmed_at = NULL WHERE id = ?`,
		in.EncPrivateRecovery, recoveryHash, in.EncNextKeyRecovery, in.EncPreviousKeysRecovery, sess.UserID); err != nil {
		return err
	}
	// A reset started with the old words would still finish.
	if _, err := tx.Exec(`DELETE FROM reset_tokens WHERE user_id = ?`, sess.UserID); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetTokenTTL is how long a password reset token stays valid.
const ResetTokenTTL = 10 * time.Minute

// RecoverStartResult carries what the client needs to open its keys with
// the recovery key, and the token that lets it finish the reset. BoxPublic
// and SignPublic are the account's current public keys: the client resets
// only when the keys the words open are these.
type RecoverStartResult struct {
	ResetToken              string `json:"resetToken"`
	Kdf                     KDF    `json:"kdf"`
	BoxPublic               string `json:"boxPublic"`
	SignPublic              string `json:"signPublic"`
	EncPrivateRecovery      string `json:"encPrivateRecovery"`
	EncNextKeyRecovery      string `json:"encNextKeyRecovery"`
	EncPreviousKeysRecovery string `json:"encPreviousKeysRecovery"`
}

// RecoverStart checks recoveryAuth under the login rate limits and issues a
// single-use reset token. Wrong words and unknown emails fail alike after
// the same Argon2id run; a disabled account says so only to the right words.
func (s *Service) RecoverStart(ctx context.Context, ip, email, recoveryAuthB64 string) (RecoverStartResult, error) {
	email = normEmail(email)
	recovery, err := base64.RawURLEncoding.DecodeString(recoveryAuthB64)
	if err != nil {
		recovery = nil
	}
	var userID, hash string
	err = s.st.DB.QueryRow(`SELECT id, recovery_auth_hash FROM users WHERE email = ?`, email).Scan(&userID, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return RecoverStartResult{}, err
	}
	// An unknown email verifies against "", which costs the same Argon2id run.
	if err := s.verify(ip, email, recovery, hash); err != nil {
		return RecoverStartResult{}, err
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return RecoverStartResult{}, err
	}
	defer tx.Rollback()
	var res RecoverStartResult
	var current, params string
	var disabled bool
	if err := tx.QueryRow(`SELECT recovery_auth_hash, disabled, kdf_params, box_public, sign_public, enc_private_recovery, enc_next_key_recovery, enc_previous_keys_recovery FROM users WHERE id = ?`, userID).
		Scan(&current, &disabled, &params, &res.BoxPublic, &res.SignPublic, &res.EncPrivateRecovery, &res.EncNextKeyRecovery, &res.EncPreviousKeysRecovery); err != nil {
		return RecoverStartResult{}, err
	}
	if current != hash {
		// A key replacement gave the account new words meanwhile.
		return RecoverStartResult{}, ErrBadCredentials
	}
	if disabled {
		return RecoverStartResult{}, ErrAccountDisabled
	}
	if err := json.Unmarshal([]byte(params), &res.Kdf); err != nil {
		return RecoverStartResult{}, err
	}
	now := store.Now()
	// One live token per account; expired ones of anyone go too.
	if _, err := tx.Exec(`DELETE FROM reset_tokens WHERE user_id = ? OR expires_at <= ?`, userID, now); err != nil {
		return RecoverStartResult{}, err
	}
	res.ResetToken = ids.Random(32)
	if _, err := tx.Exec(`INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES (?,?,?)`,
		secret.TokenHash(res.ResetToken), userID, now+ResetTokenTTL.Milliseconds()); err != nil {
		return RecoverStartResult{}, err
	}
	return res, tx.Commit()
}

// RecoverFinishInput sets a new password after RecoverStart. EncNextKey and
// EncPreviousKeys are the account's next key and previous keys rewrapped
// under the new password, each required exactly when the account has one.
// An account without a recovery copy of its next key cannot rewrap the old
// one, so it sends a fresh next key instead: NextSignHash, EncNextKey and
// EncNextKeyRecovery together.
type RecoverFinishInput struct {
	ResetToken         string `json:"resetToken"`
	NewKdfSalt         string `json:"newKdfSalt"`
	NewAuthKey         string `json:"newAuthKey"`
	EncPrivateMaster   string `json:"encPrivateMaster"`
	EncNextKey         string `json:"encNextKey"`
	EncPreviousKeys    string `json:"encPreviousKeys"`
	NextSignHash       string `json:"nextSignHash"`
	EncNextKeyRecovery string `json:"encNextKeyRecovery"`
}

// ErrBadResetToken: the reset token is unknown, used or expired.
var ErrBadResetToken = errors.New("bad_reset_token")

// RecoverFinish spends the reset token, replaces the password and the
// password-wrapped keys, and deletes every session and device of the
// account, whose id it returns. The recovery-wrapped keys stay, except that
// a fresh next key brings its own recovery copy.
func (s *Service) RecoverFinish(ctx context.Context, in RecoverFinishInput) (string, error) {
	switch {
	case in.ResetToken == "" || len(in.ResetToken) > 100:
		return "", ErrBadResetToken
	case !decodeLen(in.NewKdfSalt, 16):
		return "", ValidationError{"newKdfSalt"}
	case !decodeLen(in.NewAuthKey, 32):
		return "", ValidationError{"newAuthKey"}
	case !decodeLen(in.EncPrivateMaster, 0):
		return "", ValidationError{"encPrivateMaster"}
	case in.EncNextKey != "" && !decodeLen(in.EncNextKey, 0):
		return "", ValidationError{"encNextKey"}
	case in.EncPreviousKeys != "" && !decodeLen(in.EncPreviousKeys, 0):
		return "", ValidationError{"encPreviousKeys"}
	}
	freshNext := in.NextSignHash != "" || in.EncNextKeyRecovery != ""
	if freshNext && (!decodeLen(in.NextSignHash, 32) || !decodeLen(in.EncNextKey, 0) || !decodeLen(in.EncNextKeyRecovery, 0)) {
		return "", ValidationError{"nextKey"}
	}
	tokenHash := secret.TokenHash(in.ResetToken)
	// Checked before the slow hash, so that guessing tokens costs nothing.
	var live int
	if err := s.st.DB.QueryRow(`SELECT COUNT(*) FROM reset_tokens WHERE token_hash = ? AND expires_at > ?`, tokenHash, store.Now()).Scan(&live); err != nil {
		return "", err
	}
	if live == 0 {
		return "", ErrBadResetToken
	}
	newKey, _ := base64.RawURLEncoding.DecodeString(in.NewAuthKey)
	newHash := secret.Hash(newKey)

	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Read again inside the transaction: of two finishes with one token,
	// only the first finds it.
	var userID string
	err = tx.QueryRow(`SELECT user_id FROM reset_tokens WHERE token_hash = ? AND expires_at > ?`, tokenHash, store.Now()).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBadResetToken
	}
	if err != nil {
		return "", err
	}
	var disabled bool
	var nextKey, nextRecovery, previousKeys string
	if err := tx.QueryRow(`SELECT disabled, enc_next_key, enc_next_key_recovery, enc_previous_keys FROM users WHERE id = ?`, userID).
		Scan(&disabled, &nextKey, &nextRecovery, &previousKeys); err != nil {
		return "", err
	}
	if disabled {
		return "", ErrAccountDisabled
	}
	if nextRecovery != "" {
		// The words open the old next key; its commitment stays.
		if freshNext {
			return "", ValidationError{"nextKey"}
		}
		if !rewrapped(nextKey, in.EncNextKey) {
			return "", ValidationError{"encNextKey"}
		}
	} else if !freshNext && (in.EncNextKey != "" || nextKey != "") {
		// Without a recovery copy the old next key cannot be rewrapped: a
		// fresh one replaces it, or the account had none.
		return "", ValidationError{"nextKey"}
	}
	if !rewrapped(previousKeys, in.EncPreviousKeys) {
		return "", ValidationError{"encPreviousKeys"}
	}
	if _, err := tx.Exec(`DELETE FROM reset_tokens WHERE user_id = ?`, userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE users SET kdf_salt = ?, auth_hash = ?, enc_private_master = ?, enc_next_key = ?, enc_previous_keys = ? WHERE id = ?`,
		in.NewKdfSalt, newHash, in.EncPrivateMaster, in.EncNextKey, in.EncPreviousKeys, userID); err != nil {
		return "", err
	}
	if freshNext {
		if _, err := tx.Exec(`UPDATE users SET next_sign_hash = ?, enc_next_key_recovery = ? WHERE id = ?`, in.NextSignHash, in.EncNextKeyRecovery, userID); err != nil {
			return "", err
		}
	}
	for _, q := range []string{`DELETE FROM sessions WHERE user_id = ?`, `DELETE FROM devices WHERE user_id = ?`} {
		if _, err := tx.Exec(q, userID); err != nil {
			return "", err
		}
	}
	return userID, tx.Commit()
}

// Me returns the caller's account.
func (s *Service) Me(sess Session) (User, error) {
	u := User{UserID: sess.UserID}
	err := s.st.DB.QueryRow(`SELECT email, is_admin, box_public, sign_public, next_sign_hash, recovery_confirmed_at IS NOT NULL FROM users WHERE id = ?`, sess.UserID).Scan(&u.Email, &u.IsAdmin, &u.BoxPublic, &u.SignPublic, &u.NextSignHash, &u.RecoveryConfirmed)
	return u, err
}

// DeviceInfo is one entry of the devices list.
type DeviceInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	LastSeen int64  `json:"lastSeen"`
	Current  bool   `json:"current"`
}

// Devices lists the caller's signed-in devices.
func (s *Service) Devices(sess Session) ([]DeviceInfo, error) {
	rows, err := s.st.DB.Query(`SELECT id, name, platform, last_seen FROM devices WHERE user_id = ? ORDER BY last_seen DESC`, sess.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeviceInfo{}
	for rows.Next() {
		var d DeviceInfo
		if err := rows.Scan(&d.ID, &d.Name, &d.Platform, &d.LastSeen); err != nil {
			return nil, err
		}
		d.Current = d.ID == sess.DeviceID
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteDevice signs one of the caller's devices out.
func (s *Service) DeleteDevice(sess Session, id string) error {
	res, err := s.st.DB.Exec(`DELETE FROM devices WHERE id = ? AND user_id = ?`, id, sess.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// limiter counts failed and in-flight attempts per key in a sliding window.
// Keys whose window has passed are swept out, at most once a window, so
// addresses seen once do not pile up.
type limiter struct {
	mu        sync.Mutex
	max       int
	window    time.Duration
	hits      map[string][]time.Time
	lastSweep time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) prune(key string, now time.Time) []time.Time {
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = kept
	return kept
}

// reserve counts an attempt against key unless the window is already full.
func (l *limiter) reserve(key string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.lastSweep) >= l.window {
		for k := range l.hits {
			l.prune(k, now)
		}
		l.lastSweep = now
	}
	hits := l.prune(key, now)
	if len(hits) >= l.max {
		return time.Time{}, false
	}
	l.hits[key] = append(hits, now)
	return now, true
}

// release takes back a reserved attempt that did not fail.
func (l *limiter) release(key string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.Index(l.hits[key], at); i >= 0 {
		l.hits[key] = slices.Delete(l.hits[key], i, i+1)
	}
	l.prune(key, time.Now())
}
