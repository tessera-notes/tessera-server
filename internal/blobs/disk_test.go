package blobs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDiskRoundTrip(t *testing.T) {
	d := NewDisk(t.TempDir())
	data := bytes.Repeat([]byte{1, 2, 3}, 1000)
	n, err := d.Put("v1", "b1", bytes.NewReader(data), 1<<20)
	if err != nil || n != int64(len(data)) {
		t.Fatal(n, err)
	}
	rc, err := d.Open("v1", "b1")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("bytes differ")
	}
	if _, err := d.Put("v1", "b1", bytes.NewReader([]byte("x")), 1<<20); !errors.Is(err, ErrExists) {
		t.Fatalf("second put: %v", err)
	}
	if err := d.Delete("v1", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Open("v1", "b1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestDiskTooLargeLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	d := NewDisk(dir)
	if _, err := d.Put("v1", "big", bytes.NewReader(make([]byte, 101)), 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "v1"))
	if len(entries) != 0 {
		t.Fatalf("left files: %v", entries)
	}
}
