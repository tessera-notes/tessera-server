package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
)

// Check verifies, without changing it, that the database at path is sound
// and has a schema this server knows: its own or an older one.
func Check(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity check: %s", result)
	}
	rows, err := db.Query(`SELECT name FROM schema_migrations ORDER BY name`)
	if err != nil {
		return fmt.Errorf("not a Tessera database: %w", err)
	}
	defer rows.Close()
	var applied []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		applied = append(applied, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// ReadDir returns the names sorted.
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	var known []string
	for _, e := range entries {
		known = append(known, e.Name())
	}
	if len(applied) == 0 {
		return errors.New("not a Tessera database: it has no schema version")
	}
	if len(applied) > len(known) || !slices.Equal(applied, known[:len(applied)]) {
		return fmt.Errorf("its schema version %s is not one this server knows; use the server version that made it, or a newer one", applied[len(applied)-1])
	}
	return nil
}
