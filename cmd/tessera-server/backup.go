package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/tessera-notes/tessera-server/internal/backup"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/lockfile"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// restore replaces the database of dataDir with the backup at src, keeping
// the old one, and signs everyone out. The server must be stopped.
func restore(dataDir, src string, stdout io.Writer) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	for _, l := range []struct{ name, held string }{
		{lockfile.Server, "the server is running; stop it first"},
		{lockfile.Backup, "a backup or restore is running"},
	} {
		release, err := lockfile.Lock(filepath.Join(dataDir, l.name))
		if errors.Is(err, lockfile.ErrLocked) {
			return errors.New(l.held)
		}
		if err != nil {
			return err
		}
		defer release()
	}
	db := filepath.Join(dataDir, "tessera.db")
	old := db + ".before-restore"
	for _, p := range []string{old, old + "-wal"} {
		if err := backup.MustNotExist(p); err != nil {
			return fmt.Errorf("%w: it holds the database from before an earlier restore; move it elsewhere first", err)
		}
	}
	if err := mustBeComplete(src); err != nil {
		return err
	}

	// The backup is prepared beside the database and moved into place only
	// when it is ready, so a failure changes nothing.
	staged := db + ".restoring"
	backup.RemoveDatabase(staged)
	defer backup.RemoveDatabase(staged)
	if err := copyChecked(src, staged); err != nil {
		return err
	}
	if err := signEveryoneOut(staged); err != nil {
		return err
	}
	if err := backup.SyncPath(staged); err != nil {
		return err
	}

	// The link keeps the old database while tessera.db always exists. Its
	// WAL file, left by a server that did not stop cleanly, goes with it:
	// SQLite would otherwise apply it to the restored database.
	err := os.Link(db, old)
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(db+"-wal", old+"-wal"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Remove(db + "-shm"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(staged, db); err != nil {
		return err
	}
	if err := backup.SyncPath(dataDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Restored %s from %s.\n", db, src)
	if had {
		fmt.Fprintf(stdout, "The database from before is kept as %s.\n", old)
	}
	fmt.Fprintf(stdout, "Everyone is signed out and has to log in again.\n")
	fmt.Fprintf(stdout, "Now restore the blobs folder (%s) from the same backup, then start the server.\n", filepath.Join(dataDir, "blobs"))
	return nil
}

// signEveryoneOut deletes every session, device and reset token of the
// database at path, so none revoked since the backup comes back, and the
// pause the backup was taken under. Every user's recovery words count as
// not confirmed again: words made since the backup do not work on the
// restored server, so the app asks everyone to type theirs. It starts a new server generation and
// adds it to the backup's history of restores with each vault's head seq,
// so devices that synced past the backup, through this restore or earlier
// ones, learn of it. It leaves a single file.
func signEveryoneOut(path string) error {
	st, err := store.Open(path)
	if err != nil {
		return err
	}
	defer st.Close()
	tx, err := st.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM sessions`, `DELETE FROM devices`, `DELETE FROM reset_tokens`, `UPDATE users SET recovery_confirmed_at = NULL`} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM settings WHERE key = ?`, housekeeping.KeyBlobDeletesPausedUntil); err != nil {
		return err
	}
	gen := store.NewGeneration()
	var seq int64
	if err := tx.QueryRow(`INSERT INTO restores (generation, at) VALUES (?, ?) RETURNING seq`, gen, store.Now()).Scan(&seq); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO restore_heads (restore_seq, vault_id, head_seq) SELECT ?, id, head_seq FROM vaults`, seq); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, store.KeyGeneration, gen); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Leaving WAL mode moves everything into the file; the server turns
	// it on again.
	if _, err := st.DB.Exec(`PRAGMA journal_mode=DELETE`); err != nil {
		return err
	}
	return st.Close()
}

// mustBeComplete refuses a database copied by hand while in use: it has
// writes in a file beside it, which would be lost.
func mustBeComplete(src string) error {
	if fi, err := os.Stat(src + "-wal"); err == nil && fi.Size() > 0 {
		return fmt.Errorf("%s-wal exists, so %s is not a complete copy; restore a file made by the backup command", src, src)
	}
	return nil
}

// copyChecked copies the backup at src to the new file dest and checks it.
func copyChecked(src, dest string) error {
	if err := copyPrivate(src, dest); err != nil {
		return err
	}
	if err := store.Check(dest); err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	return nil
}

// checkOnly makes restore's checks of the backup at src and, unless
// blobsList is empty, writes the blobs it references to that new file, one
// path in the blobs folder a line. It works on a private copy and needs no data folder.
func checkOnly(src, blobsList string, stdout io.Writer) error {
	if blobsList != "" {
		if err := backup.MustNotExist(blobsList); err != nil {
			return err
		}
	}
	if err := mustBeComplete(src); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "tessera-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	db := filepath.Join(dir, "tessera.db")
	if err := copyChecked(src, db); err != nil {
		return err
	}
	paths, err := referencedBlobs(db)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	if blobsList != "" {
		if err := writeNew(blobsList, paths); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "%s passes the checks and references %d blobs. Nothing was restored.\n", src, len(paths))
	return nil
}

// referencedBlobs are the blobs the changes of the database at path refer
// to, each once, sorted, as <vault id>/<blob id>: where blobs.Disk keeps it
// in the blobs folder.
func referencedBlobs(path string) ([]string, error) {
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	rows, err := st.DB.Query(`SELECT DISTINCT vault_id || '/' || content_blob_id AS path FROM changes WHERE content_blob_id IS NOT NULL ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, rows.Err()
}

// writeNew writes lines to a new file, never over an existing one.
func writeNew(path string, lines []string) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	_, err = f.WriteString(b.String())
	return errors.Join(err, f.Close())
}

// copyPrivate copies src to the new file dest, readable by its owner only.
func copyPrivate(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
