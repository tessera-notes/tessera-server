package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
)

const kb = 1 << 10

func (s *testServer) putBlob(a account, vault string, size int) resp {
	s.t.Helper()
	return s.do("PUT", "/vaults/"+vault+"/blobs/"+b64(16), a.token, make([]byte, size))
}

func (s *testServer) ownedBytes(a account) int64 {
	s.t.Helper()
	var n int64
	if err := s.store.DB.QueryRow(`SELECT owned_bytes FROM users WHERE id = ?`, a.userID).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *testServer) setQuota(adm account, a account, mb int) {
	s.t.Helper()
	if r := s.patchUser(adm, a.userID, map[string]any{"quotaMB": mb}); r.status != 200 {
		s.t.Fatalf("set quota: %d %s", r.status, r.raw)
	}
}

// blobFiles counts the files stored for a vault, temporary ones included.
func (s *testServer) blobFiles(vault string) int {
	s.t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "blobs", vault))
	if err != nil && !os.IsNotExist(err) {
		s.t.Fatal(err)
	}
	return len(entries)
}

func wantQuotaExceeded(t *testing.T, r resp) {
	t.Helper()
	if r.status != 413 || r.body["error"] != "quota_exceeded" {
		t.Fatalf("want quota_exceeded, got %d %s", r.status, r.raw)
	}
}

func TestQuotaRefusesOverLimit(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	s.setQuota(a, a, 1)

	// The editor has no quota of its own; the owner's applies.
	if r := s.putBlob(b, v, 600*kb); r.status != 201 {
		t.Fatalf("under quota: %d %s", r.status, r.raw)
	}
	wantQuotaExceeded(t, s.putBlob(b, v, 600*kb))
	// Exactly the quota fits, one byte more does not.
	if r := s.putBlob(a, v, 424*kb); r.status != 201 {
		t.Fatalf("up to the quota: %d %s", r.status, r.raw)
	}
	wantQuotaExceeded(t, s.putBlob(a, v, 1))
	if got := s.ownedBytes(a); got != 1024*kb {
		t.Fatalf("owner's bytes: %d", got)
	}
	if got := s.ownedBytes(b); got != 0 {
		t.Fatalf("uploader's bytes: %d", got)
	}
	if n := s.blobFiles(v); n != 2 {
		t.Fatalf("files on disk: %d", n)
	}
}

// A declared length over the quota is refused without waiting for the body.
func TestQuotaRefusesBeforeReadingTheBody(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	s.setQuota(a, a, 1)

	c, err := net.Dial("tcp", strings.TrimPrefix(s.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "PUT /api/v1/vaults/%s/blobs/%s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", v, b64(16), a.token, 2048*kb)
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer before the body: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 413 || !strings.Contains(string(body), "quota_exceeded") {
		t.Fatalf("got %d %s", res.StatusCode, body)
	}
	if n := s.blobFiles(v); n != 0 {
		t.Fatalf("files on disk: %d", n)
	}
}

func TestQuotaUnknownLength(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	s.setQuota(a, a, 1)

	// A reader of no known type is sent chunked, without a Content-Length.
	req, _ := http.NewRequest("PUT", s.URL+"/api/v1/vaults/"+v+"/blobs/"+b64(16), io.LimitReader(strings.NewReader(strings.Repeat("x", 2048*kb)), 2048*kb))
	req.Header.Set("Authorization", "Bearer "+a.token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 413 || !strings.Contains(string(body), "quota_exceeded") {
		t.Fatalf("got %d %s", res.StatusCode, body)
	}
	if n := s.blobFiles(v); n != 0 {
		t.Fatalf("files on disk: %d", n)
	}
	if got := s.ownedBytes(a); got != 0 {
		t.Fatalf("owned: %d", got)
	}
}

func TestQuotaRacingUploads(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	s.setQuota(a, a, 1)

	status := make(chan int, 8)
	for range cap(status) {
		id := b64(16)
		go func() {
			req, _ := http.NewRequest("PUT", s.URL+"/api/v1/vaults/"+v+"/blobs/"+id, strings.NewReader(strings.Repeat("x", 300*kb)))
			req.Header.Set("Authorization", "Bearer "+a.token)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				status <- 0
				return
			}
			res.Body.Close()
			status <- res.StatusCode
		}()
	}
	count := map[int]int{}
	for range cap(status) {
		count[<-status]++
	}
	if count[201] != 3 || count[413] != 5 {
		t.Fatalf("statuses: %v", count)
	}
	if got := s.ownedBytes(a); got != 900*kb {
		t.Fatalf("owned: %d", got)
	}
	if n := s.blobFiles(v); n != 3 {
		t.Fatalf("files on disk: %d", n)
	}
}

func TestQuotaUnlimitedByDefault(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	if r := s.putBlob(a, v, 2048*kb); r.status != 201 {
		t.Fatalf("unlimited: %d %s", r.status, r.raw)
	}
	// A default quota applies to users without their own.
	if r := s.do("PATCH", "/admin/settings", a.token, map[string]any{"defaultQuotaMB": 1}); r.status != 200 {
		t.Fatalf("settings: %d %s", r.status, r.raw)
	}
	wantQuotaExceeded(t, s.putBlob(a, v, 1))
	// A user's own 0 is unlimited whatever the default.
	s.setQuota(a, a, 0)
	if r := s.putBlob(a, v, 2048*kb); r.status != 201 {
		t.Fatalf("own unlimited: %d %s", r.status, r.raw)
	}
}

func TestTransferMovesOwnedBytes(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	other := s.createVault(a)
	s.addMember(a, v, 2, b, "editor")
	s.setQuota(a, b, 1)
	for _, up := range []struct {
		vault string
		size  int
	}{{v, 600 * kb}, {v, 600 * kb}, {other, 100 * kb}} {
		if r := s.putBlob(a, up.vault, up.size); r.status != 201 {
			t.Fatalf("upload: %d %s", r.status, r.raw)
		}
	}

	// The transfer may take the new owner over quota; uploads then stop.
	s.mustMembership(a, v, 3, "transfer", b.userID, "owner")
	if got := s.ownedBytes(a); got != 100*kb {
		t.Fatalf("old owner: %d", got)
	}
	if got := s.ownedBytes(b); got != 1200*kb {
		t.Fatalf("new owner: %d", got)
	}
	wantQuotaExceeded(t, s.putBlob(a, v, 1))
}

func TestRecountOwned(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	b := s.signup("b@example.com")
	v := s.createVault(a)
	other := s.createVault(a)
	for _, vault := range []string{v, other} {
		if r := s.putBlob(a, vault, 10*kb); r.status != 201 {
			t.Fatalf("upload: %d %s", r.status, r.raw)
		}
	}
	if _, err := s.store.DB.Exec(`UPDATE users SET owned_bytes = 12345`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.store.DB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := admin.RecountOwned(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := s.ownedBytes(a); got != 20*kb {
		t.Fatalf("owner: %d", got)
	}
	if got := s.ownedBytes(b); got != 0 {
		t.Fatalf("user without vaults: %d", got)
	}
}

func TestQuotaLoweredDuringAnUploadDoesNotCutItOff(t *testing.T) {
	s := newTestServer(t)
	a := s.signup("admin@example.com")
	v := s.createVault(a)
	s.setQuota(a, a, 2)

	body, send := io.Pipe()
	req, _ := http.NewRequest("PUT", s.URL+"/api/v1/vaults/"+v+"/blobs/"+b64(16), body)
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.ContentLength = 1536 * kb
	status := make(chan int, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			status <- 0
			return
		}
		res.Body.Close()
		status <- res.StatusCode
	}()
	if _, err := send.Write(make([]byte, 512*kb)); err != nil {
		t.Fatal(err)
	}
	// The temporary file shows the server has let the upload in.
	for end := time.Now().Add(5 * time.Second); s.blobFiles(v) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the upload did not start")
		}
	}
	s.setQuota(a, a, 1)
	if _, err := send.Write(make([]byte, 1024*kb)); err != nil {
		t.Fatal(err)
	}
	send.Close()
	if got := <-status; got != 201 {
		t.Fatalf("upload in progress: %d", got)
	}
	wantQuotaExceeded(t, s.putBlob(a, v, 1))
}
