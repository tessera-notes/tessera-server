// Package auth implements accounts, sessions and devices on top of the store.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	SetupCode          string `json:"setupCode"`
	Device             Device `json:"device"`
}

// Session is an authenticated device session.
type Session struct {
	Token    string `json:"token"`
	UserID   string `json:"userId"`
	DeviceID string `json:"deviceId"`
}

// User is the public view of an account.
type User struct {
	UserID     string `json:"userId"`
	Email      string `json:"email"`
	IsAdmin    bool   `json:"isAdmin"`
	BoxPublic  string `json:"boxPublic"`
	SignPublic string `json:"signPublic"`
}

// Service implements the account operations.
type Service struct {
	st         *store.Store
	signupMode func() string
	limiter    *limiter
}

// New creates the service. signupMode returns "open", "invite" or "closed".
func New(st *store.Store, signupMode func() string) *Service {
	return &Service{st: st, signupMode: signupMode, limiter: newLimiter(10, time.Minute)}
}

// ValidationError marks malformed input (400 bad_request).
type ValidationError struct{ Field string }

func (e ValidationError) Error() string { return "bad_request: " + e.Field }

func decodeLen(s string, n int) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && (n == 0 && len(b) > 0 && len(b) <= 4096 || len(b) == n)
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
	}
	return nil
}

// Signup creates an account and its first device session.
func (s *Service) Signup(ctx context.Context, in SignupInput) (Session, bool, error) {
	if err := in.validate(); err != nil {
		return Session{}, false, err
	}
	n, err := s.st.UserCount()
	if err != nil {
		return Session{}, false, err
	}
	first := n == 0
	if first {
		if in.SetupCode == "" || !s.st.CheckSetupCode(in.SetupCode) {
			return Session{}, false, ErrSetupCodeRequired
		}
	} else if s.signupMode() != "open" {
		return Session{}, false, ErrSignupClosed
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
	var taken int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE email = ?`, in.Email).Scan(&taken); err != nil {
		return Session{}, false, err
	}
	if taken > 0 {
		return Session{}, false, ErrEmailTaken
	}
	userID, now := ids.New(), store.Now()
	if _, err := tx.Exec(`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, is_admin, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		userID, in.Email, in.KdfSalt, string(kdf), authHash, in.BoxPublic, in.SignPublic, in.EncPrivateMaster, in.EncPrivateRecovery, recoveryHash, first, now); err != nil {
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

func newSession(tx *sql.Tx, userID string, d Device) (Session, error) {
	sess := Session{Token: ids.Random(32), UserID: userID, DeviceID: ids.New()}
	now := store.Now()
	if _, err := tx.Exec(`INSERT INTO devices (id, user_id, name, platform, created, last_seen) VALUES (?,?,?,?,?,?)`, sess.DeviceID, userID, d.Name, d.Platform, now, now); err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(`INSERT INTO sessions (token_hash, user_id, device_id, created, last_seen) VALUES (?,?,?,?,?)`, secret.TokenHash(sess.Token), userID, sess.DeviceID, now, now); err != nil {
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
}

// Login checks the client's authKey and opens a new device session.
func (s *Service) Login(ctx context.Context, email, authKeyB64 string, d Device) (LoginResult, error) {
	email = normEmail(email)
	if !validDevice(d) {
		return LoginResult{}, ValidationError{"device"}
	}
	if s.limiter.blocked(email) {
		return LoginResult{}, ErrRateLimited
	}
	authKey, err := base64.RawURLEncoding.DecodeString(authKeyB64)
	if err != nil {
		authKey = nil
	}
	var res LoginResult
	var hash string
	err = s.st.DB.QueryRow(`SELECT id, auth_hash, enc_private_master, box_public, sign_public FROM users WHERE email = ?`, email).
		Scan(&res.UserID, &hash, &res.EncPrivateMaster, &res.BoxPublic, &res.SignPublic)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return LoginResult{}, err
	}
	// Verify runs Argon2id even for unknown emails so timing matches.
	if !secret.Verify(authKey, hash) || err != nil {
		s.limiter.fail(email)
		return LoginResult{}, ErrBadCredentials
	}
	tx, err := s.st.DB.BeginTx(ctx, nil)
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

// Authenticate resolves a token to its session and marks it seen.
func (s *Service) Authenticate(token string) (Session, error) {
	h := secret.TokenHash(token)
	sess := Session{Token: token}
	err := s.st.DB.QueryRow(`SELECT user_id, device_id FROM sessions WHERE token_hash = ?`, h).Scan(&sess.UserID, &sess.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrRevoked
	}
	if err != nil {
		return Session{}, err
	}
	now := store.Now()
	_, _ = s.st.DB.Exec(`UPDATE devices SET last_seen = ? WHERE id = ? AND last_seen < ?`, now, sess.DeviceID, now-30_000)
	return sess, nil
}

// Logout ends a session and removes its device.
func (s *Service) Logout(sess Session) error {
	_, err := s.st.DB.Exec(`DELETE FROM devices WHERE id = ? AND user_id = ?`, sess.DeviceID, sess.UserID)
	return err
}

// PasswordInput is the password change request.
type PasswordInput struct {
	AuthKey             string `json:"authKey"`
	NewKdfSalt          string `json:"newKdfSalt"`
	NewAuthKey          string `json:"newAuthKey"`
	NewEncPrivateMaster string `json:"newEncPrivateMaster"`
}

// ChangePassword replaces the auth key and encrypted private key and signs
// out every other device of the user.
func (s *Service) ChangePassword(ctx context.Context, sess Session, in PasswordInput) error {
	if !decodeLen(in.NewKdfSalt, 16) || !decodeLen(in.NewAuthKey, 32) || !decodeLen(in.NewEncPrivateMaster, 0) {
		return ValidationError{"password"}
	}
	var hash string
	if err := s.st.DB.QueryRow(`SELECT auth_hash FROM users WHERE id = ?`, sess.UserID).Scan(&hash); err != nil {
		return err
	}
	current, _ := base64.RawURLEncoding.DecodeString(in.AuthKey)
	if !secret.Verify(current, hash) {
		return ErrBadCredentials
	}
	newKey, _ := base64.RawURLEncoding.DecodeString(in.NewAuthKey)
	newHash := secret.Hash(newKey)
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET kdf_salt = ?, auth_hash = ?, enc_private_master = ? WHERE id = ?`, in.NewKdfSalt, newHash, in.NewEncPrivateMaster, sess.UserID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM devices WHERE user_id = ? AND id != ?`, sess.UserID, sess.DeviceID); err != nil {
		return err
	}
	return tx.Commit()
}

// Me returns the caller's account.
func (s *Service) Me(sess Session) (User, error) {
	u := User{UserID: sess.UserID}
	err := s.st.DB.QueryRow(`SELECT email, is_admin, box_public, sign_public FROM users WHERE id = ?`, sess.UserID).Scan(&u.Email, &u.IsAdmin, &u.BoxPublic, &u.SignPublic)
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

// limiter counts failures per key in a sliding window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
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

func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) >= l.max
}

func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.hits[key] = append(l.prune(key, now), now)
}
