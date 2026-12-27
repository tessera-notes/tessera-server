package main

import (
	"errors"
	"os"
	"syscall"
)

const (
	// serverLock is held while serving, so a restore cannot replace a
	// database in use.
	serverLock = "server.lock"
	// backupLock is held by a backup or restore, so one cannot end the
	// other's pause or move its database.
	backupLock = "backup.lock"
)

var errLocked = errors.New("locked by another process")

// lockFile takes an exclusive lock on path, creating the file, without
// waiting. The lock lasts until release is called or the process ends.
func lockFile(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
