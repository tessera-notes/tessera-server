// Package backup copies the database of a data folder that may be in use.
// The backup command and the server's backup endpoint share it.
package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/lockfile"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// Folder is the folder of the data folder that ToFolder writes to.
const Folder = "backup"

// tempPrefix starts the name of a copy not yet complete.
const tempPrefix = ".tessera-backup-"

// ErrRunning: another backup or restore holds the lock.
var ErrRunning = errors.New("another backup or restore is running")

// backupPause is how long blob deletion stays paused after a backup, so the
// blobs folder can be copied.
const backupPause = time.Hour

// Copy copies the database of dataDir, which may be in use, to dest. Blob
// deletion is paused meanwhile and for backupPause afterwards, so the blobs
// the copy references stay until they are copied too. A failed backup puts
// back the pause there was before it, if any (an earlier backup's).
func Copy(ctx context.Context, dataDir, dest string) error {
	release, err := lock(dataDir)
	if err != nil {
		return err
	}
	defer release()
	return copyDatabase(ctx, dataDir, dest)
}

// ToFolder makes a copy as Copy does, in the folder backup of dataDir, and
// returns its file name. Only that newest copy stays in the folder: once it
// is made, earlier copies and what interrupted ones left are removed. A
// failure to remove them is returned with the name, as the copy is good.
func ToFolder(ctx context.Context, dataDir string) (name string, prune error, err error) {
	release, err := lock(dataDir)
	if err != nil {
		return "", nil, err
	}
	defer release()
	dir := filepath.Join(dataDir, Folder)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	// Also when it was made by someone else, as a mounted volume is.
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", nil, err
	}
	name = "tessera-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".db"
	if err := copyDatabase(ctx, dataDir, filepath.Join(dir, name)); err != nil {
		return "", nil, err
	}
	return name, removeOthers(dir, name), nil
}

// removeOthers removes every copy in dir but keep. Only names a backup
// gives its files are touched.
func removeOthers(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var failed []error
	for _, e := range entries {
		n := e.Name()
		ours := strings.HasPrefix(n, "tessera-") && strings.HasSuffix(n, ".db") || strings.HasPrefix(n, tempPrefix)
		if ours && n != keep {
			failed = append(failed, os.Remove(filepath.Join(dir, n)))
		}
	}
	return errors.Join(failed...)
}

func lock(dataDir string) (release func(), err error) {
	release, err = lockfile.Lock(filepath.Join(dataDir, lockfile.Backup))
	if errors.Is(err, lockfile.ErrLocked) {
		return nil, ErrRunning
	}
	return release, err
}

// copyDatabase is Copy under the backup lock.
func copyDatabase(ctx context.Context, dataDir, dest string) (err error) {
	if err := MustNotExist(dest); err != nil {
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
	f, err := os.CreateTemp(filepath.Dir(dest), tempPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	defer RemoveDatabase(tmp)
	if _, err := st.DB.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	if err := store.Check(tmp); err != nil {
		return fmt.Errorf("the copy is not usable: %w", err)
	}
	if err := SyncPath(tmp); err != nil {
		return err
	}
	// The hour counts from the end of the backup.
	if err := pause(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return SyncPath(filepath.Dir(dest))
}

// MustNotExist fails when there is something at path.
func MustNotExist(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s exists", path)
}

// RemoveDatabase removes a temporary database and SQLite's files beside it.
func RemoveDatabase(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		os.Remove(path + suffix)
	}
}

// SyncPath flushes a file or folder to disk.
func SyncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
