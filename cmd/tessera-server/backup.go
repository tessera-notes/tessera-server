package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// backupPause is how long blob deletion stays paused after a backup, so the
// blobs folder can be copied.
const backupPause = time.Hour

// backup copies the database of dataDir, which may be in use, to dest. Blob
// deletion is paused meanwhile and for backupPause afterwards, so the blobs
// the copy references stay until they are copied too. A failed backup puts
// back the pause there was before it, if any (an earlier backup's).
func backup(ctx context.Context, dataDir, dest string) (err error) {
	release, err := lockFile(filepath.Join(dataDir, backupLock))
	if errors.Is(err, errLocked) {
		return errors.New("another backup or restore is running")
	}
	if err != nil {
		return err
	}
	defer release()
	if err := mustNotExist(dest); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dataDir, "tessera.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	previous, err := st.Setting(housekeeping.KeyBlobDeletesPausedUntil)
	if err != nil {
		return err
	}
	pause := func() error {
		until := strconv.FormatInt(time.Now().Add(backupPause).Unix(), 10)
		return st.SetSetting(housekeeping.KeyBlobDeletesPausedUntil, until)
	}
	if err := pause(); err != nil {
		return err
	}
	defer func() {
		if err == nil {
			return
		}
		var e error
		if previous == "" {
			_, e = st.DB.Exec(`DELETE FROM settings WHERE key = ?`, housekeeping.KeyBlobDeletesPausedUntil)
		} else {
			e = st.SetSetting(housekeeping.KeyBlobDeletesPausedUntil, previous)
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("blob deletion stays paused for an hour: %w", e))
		}
	}()

	// The copy is made and checked beside dest and then renamed, so dest
	// is never a partial or unchecked file. The temporary file is private
	// (the database holds password hashes and the server secret), and
	// SQLite accepts an empty file as the target.
	f, err := os.CreateTemp(filepath.Dir(dest), ".tessera-backup-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	defer removeDatabase(tmp)
	if _, err := st.DB.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	if err := store.Check(tmp); err != nil {
		return fmt.Errorf("the copy is not usable: %w", err)
	}
	if err := syncPath(tmp); err != nil {
		return err
	}
	// The hour counts from the end of the backup.
	if err := pause(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return syncPath(filepath.Dir(dest))
}

// restore replaces the database of dataDir with the backup at src, keeping
// the old one, and signs everyone out. The server must be stopped.
func restore(dataDir, src string, stdout io.Writer) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	for _, l := range []struct{ name, held string }{
		{serverLock, "the server is running; stop it first"},
		{backupLock, "a backup or restore is running"},
	} {
		release, err := lockFile(filepath.Join(dataDir, l.name))
		if errors.Is(err, errLocked) {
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
		if err := mustNotExist(p); err != nil {
			return fmt.Errorf("%w: it holds the database from before an earlier restore; move it elsewhere first", err)
		}
	}
	// A database copied by hand while in use has writes in a file beside
	// it, which would be lost.
	if fi, err := os.Stat(src + "-wal"); err == nil && fi.Size() > 0 {
		return fmt.Errorf("%s-wal exists, so %s is not a complete copy; restore a file made by the backup command", src, src)
	}

	// The backup is prepared beside the database and moved into place only
	// when it is ready, so a failure changes nothing.
	staged := db + ".restoring"
	removeDatabase(staged)
	defer removeDatabase(staged)
	if err := copyPrivate(src, staged); err != nil {
		return err
	}
	if err := store.Check(staged); err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	if err := signEveryoneOut(staged); err != nil {
		return err
	}
	if err := syncPath(staged); err != nil {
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
	if err := syncPath(dataDir); err != nil {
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
// pause the backup was taken under. It starts a new server generation and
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
	for _, q := range []string{`DELETE FROM sessions`, `DELETE FROM devices`, `DELETE FROM reset_tokens`} {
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

func mustNotExist(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s exists", path)
}

// removeDatabase removes a temporary database and SQLite's files beside it.
func removeDatabase(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		os.Remove(path + suffix)
	}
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

// syncPath flushes a file or folder to disk.
func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
