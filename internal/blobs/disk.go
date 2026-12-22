// Package blobs stores encrypted file contents. Blobs are written once and
// never changed.
package blobs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Errors returned by stores.
var (
	ErrExists   = errors.New("blob exists")
	ErrNotFound = errors.New("blob not found")
	ErrTooLarge = errors.New("blob too large")
)

// Store keeps blobs per vault. Callers validate ids before calling.
type Store interface {
	Put(vault, id string, r io.Reader, max int64) (int64, error)
	Open(vault, id string) (io.ReadCloser, error)
	Delete(vault, id string) error
}

// Disk stores blobs as files under a root folder: <root>/<vault>/<id>.
type Disk struct{ root string }

// NewDisk returns a disk store rooted at dir.
func NewDisk(dir string) *Disk { return &Disk{root: dir} }

// Put writes r to a temporary file and links it into place, so a blob is
// either complete or absent. More than max bytes fails with ErrTooLarge.
func (d *Disk) Put(vault, id string, r io.Reader, max int64) (int64, error) {
	dir := filepath.Join(d.root, vault)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	final := filepath.Join(dir, id)
	if _, err := os.Stat(final); err == nil {
		return 0, ErrExists
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(r, max+1))
	if err == nil && n > max {
		err = ErrTooLarge
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if err := os.Link(tmp.Name(), final); err != nil {
		if os.IsExist(err) {
			return 0, ErrExists
		}
		return 0, err
	}
	return n, nil
}

// Open returns the blob's bytes.
func (d *Disk) Open(vault, id string) (io.ReadCloser, error) {
	f, err := os.Open(filepath.Join(d.root, vault, id))
	if os.IsNotExist(err) {
		return nil, ErrNotFound
	}
	return f, err
}

// Delete removes a blob; a missing blob is not an error.
func (d *Disk) Delete(vault, id string) error {
	err := os.Remove(filepath.Join(d.root, vault, id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
