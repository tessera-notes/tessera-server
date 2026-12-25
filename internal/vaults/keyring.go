package vaults

import (
	"database/sql"
	"encoding/base64"
	"errors"
)

// MaxKeyring is the most opaque keyring data, decoded, a user may store.
const MaxKeyring = 1 << 20

// Keyring is the user's stored keyring ciphertext; the server never parses it.
type Keyring struct {
	Version int64   `json:"version"`
	Data    *string `json:"data"`
}

// GetKeyring returns the user's keyring, or version 0 with no data.
func (s *Service) GetKeyring(userID string) (Keyring, error) {
	var k Keyring
	err := s.st.DB.QueryRow(`SELECT version, data FROM keyrings WHERE user_id = ?`, userID).Scan(&k.Version, &k.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return Keyring{}, nil
	}
	return k, err
}

// PutKeyring stores data as version baseVersion+1 when baseVersion is current.
func (s *Service) PutKeyring(userID string, baseVersion int64, data string) (Keyring, error) {
	if baseVersion < 0 || data == "" || base64.RawURLEncoding.DecodedLen(len(data)) > MaxKeyring+2 {
		return Keyring{}, ErrBadRequest
	}
	b, err := base64.RawURLEncoding.DecodeString(data)
	if err != nil || len(b) == 0 || len(b) > MaxKeyring {
		return Keyring{}, ErrBadRequest
	}
	tx, err := s.st.DB.Begin()
	if err != nil {
		return Keyring{}, err
	}
	defer tx.Rollback()
	var current int64
	err = tx.QueryRow(`SELECT version FROM keyrings WHERE user_id = ?`, userID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Keyring{}, err
	}
	if current != baseVersion {
		return Keyring{}, ErrStale
	}
	v := baseVersion + 1
	if _, err := tx.Exec(`INSERT INTO keyrings (user_id, version, data) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET version = excluded.version, data = excluded.data`, userID, v, data); err != nil {
		return Keyring{}, err
	}
	if err := tx.Commit(); err != nil {
		return Keyring{}, err
	}
	return Keyring{Version: v, Data: &data}, nil
}
