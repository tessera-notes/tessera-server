// Package store owns the SQLite database: opening it, running migrations
// and the few server-wide settings.
package store

import (
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/tessera-notes/tessera-server/internal/secret"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store wraps the database handle.
type Store struct {
	DB     *sql.DB
	secret []byte
}

// Open opens (creating if needed) the database at path and migrates it.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{DB: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.loadSecret(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.ensureGeneration(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

func (s *Store) migrate() error {
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)`); err != nil {
		return err
	}
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		var n int
		if err := s.DB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := s.DB.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (name) VALUES (?)`, name); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Setting returns a stored setting, or "" when unset.
func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting stores a setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) loadSecret() error {
	v, err := s.Setting("server_secret")
	if err != nil {
		return err
	}
	if v == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		v = base64.RawURLEncoding.EncodeToString(b)
		if err := s.SetSetting("server_secret", v); err != nil {
			return err
		}
	}
	s.secret, err = base64.RawURLEncoding.DecodeString(v)
	return err
}

// KeyGeneration is the settings key of the server generation: a random
// value made with the database and replaced by each restore from a backup,
// so a device can tell that the server it synced with went back.
const KeyGeneration = "server_generation"

// NewGeneration returns a fresh random server generation.
func NewGeneration() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Store) ensureGeneration() error {
	_, err := s.DB.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING`, KeyGeneration, NewGeneration())
	return err
}

// ServerSecret is a random 32-byte key kept in the database, used for the
// stable fake salts of unknown emails.
func (s *Store) ServerSecret() []byte { return s.secret }

// UserCount returns the number of accounts.
func (s *Store) UserCount() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// EnsureSetupCode creates and logs the one-time admin setup code when the
// server has no users and no code yet. Only its hash is stored.
func (s *Store) EnsureSetupCode(log *slog.Logger) error {
	n, err := s.UserCount()
	if err != nil || n > 0 {
		return err
	}
	existing, err := s.Setting("setup_code_hash")
	if err != nil || existing != "" {
		return err
	}
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	c := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)[:12]
	code := c[0:4] + "-" + c[4:8] + "-" + c[8:12]
	if err := s.SetSetting("setup_code_hash", secret.Hash([]byte(code))); err != nil {
		return err
	}
	log.Info("Setup code: " + code + " (enter it when creating the first account, which becomes the admin)")
	return nil
}

// CheckSetupCode reports whether code matches the stored setup code. Case and
// surrounding spaces are ignored.
func (s *Store) CheckSetupCode(code string) bool {
	stored, err := s.Setting("setup_code_hash")
	if err != nil || stored == "" {
		return false
	}
	return secret.Verify([]byte(strings.ToUpper(strings.TrimSpace(code))), stored)
}

// Now returns the current time in milliseconds.
func Now() int64 { return time.Now().UnixMilli() }
