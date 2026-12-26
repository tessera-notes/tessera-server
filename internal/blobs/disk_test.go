package blobs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestDiskWalkListsFilesPerVault(t *testing.T) {
	root := t.TempDir()
	d := NewDisk(root)
	for _, x := range [][2]string{{"v1", "a"}, {"v1", "b"}, {"v2", "c"}} {
		if _, err := d.Put(x[0], x[1], bytes.NewReader([]byte("xyz")), 10); err != nil {
			t.Fatal(err)
		}
	}
	// A stray file at the root and a folder inside a vault are skipped.
	if err := os.WriteFile(filepath.Join(root, "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "v1", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	err := d.Walk(func(vault, id string, size int64, mod time.Time) error {
		if mod.IsZero() {
			t.Fatal("no time")
		}
		got[vault+"/"+id] = size
		return nil
	})
	if err != nil || len(got) != 3 || got["v1/a"] != 3 || got["v1/b"] != 3 || got["v2/c"] != 3 {
		t.Fatalf("walk: %v %v", got, err)
	}
	if err := NewDisk(filepath.Join(root, "missing")).Walk(func(string, string, int64, time.Time) error { return nil }); err != nil {
		t.Fatalf("missing root: %v", err)
	}
}
