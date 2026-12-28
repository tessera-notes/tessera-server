// Package lockfile keeps processes that share a data folder from working
// on the same thing at once.
package lockfile

import (
	"errors"
	"os"
	"syscall"
)

// The lock files of a data folder.
const (
	// Server is held while serving, so a restore cannot replace a database
	// in use.
	Server = "server.lock"
	// Backup is held by a backup or restore, so one cannot end the other's
	// pause or move its database.
	Backup = "backup.lock"
)

// ErrLocked is returned when the lock is taken.
var ErrLocked = errors.New("locked by another process")

// Lock takes an exclusive lock on path, creating the file, without
// waiting. The lock lasts until release is called or the process ends.
func Lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
