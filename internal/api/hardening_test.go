package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

func TestJSONBodyLimit(t *testing.T) {
	s := newTestServer(t)
	big := []byte(`{"email":"` + strings.Repeat("a", 65<<10) + `"}`)
	r := s.do("POST", "/auth/login", "", big)
	if r.status != 413 || r.body["error"] != "too_large" {
		t.Fatalf("login: %d %s", r.status, r.raw)
	}
}

func TestJSONBodyLimitKeepsLargerCaps(t *testing.T) {
	s, a, v := setupVault(t)
	// Over 64 KiB, but within what these routes accepted before: each is
	// refused for its content, not its size.
	pad := strings.Repeat("A", 100<<10)
	for _, path := range []string{"/vaults/" + v + "/membership", "/vaults/" + v + "/epochs"} {
		if r := s.do("POST", path, a.token, map[string]any{"record": map[string]any{"pad": pad}, "signature": "x"}); r.status == 413 {
			t.Fatalf("%s: %d %s", path, r.status, r.raw)
		}
	}
	if r := s.do("POST", "/invites/"+b64(16)+"/accept", a.token, map[string]any{"pad": pad}); r.status == 413 {
		t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	// A grant carries an envelope per key epoch: just over 64 KiB of them.
	b := s.signup("b@example.com")
	s.addMember(a, v, 2, b, "editor")
	epochs := make([]int, 520)
	for i := range epochs {
		epochs[i] = 1
	}
	if n := len(epochs) * len(`{"epoch":1,"sealed":""},`+b64(80)); n <= 64<<10 || n > 72<<10 {
		t.Fatalf("grant of %d bytes is not just over 64 KiB", n)
	}
	s.putGrant(a, v, b.userID, epochs...)
	// The sealed keys of an invite have their own 64 KiB cap.
	in := map[string]any{"id": b64(16), "role": "editor", "expiresAt": time.Now().Add(time.Hour).UnixMilli(), "sealedKeys": b64(48 << 10)}
	if r := s.do("POST", "/vaults/"+v+"/invites", a.token, in); r.status != 204 {
		t.Fatalf("invite: %d %s", r.status, r.raw)
	}
}

// startServer serves a configured Server, its HTTP server adjusted by setup.
func startServer(t *testing.T, mutate func(*Server), setup func(*http.Server)) *testServer {
	t.Helper()
	s := newTestServer(t)
	cfg := config.Defaults()
	cfg.DataDir = s.dataDir
	st, err := store.Open(filepath.Join(cfg.DataDir, "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := newServer(cfg, st, newBlobs(cfg))
	if mutate != nil {
		mutate(h)
	}
	srv := httptest.NewUnstartedServer(h.handler())
	if setup != nil {
		setup(srv.Config)
	}
	srv.Start()
	t.Cleanup(func() { srv.Close(); st.Close() })
	s.Server = srv
	return s
}

func dialWS(t *testing.T, ctx context.Context, s *testServer) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/api/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

// expectNotice subscribes to v and commits until a notice arrives.
func expectNotice(t *testing.T, ctx context.Context, s *testServer, c *websocket.Conn, a account, v string) {
	t.Helper()
	if err := wsjson.Write(ctx, c, map[string]any{"subscribe": []string{v}}); err != nil {
		t.Fatal(err)
	}
	// Give the server a moment to register the subscription.
	time.Sleep(100 * time.Millisecond)
	s.commit(a, v, change(b64(16), 0, nil))
	var n struct {
		VaultID string `json:"vaultId"`
		Seq     int64  `json:"seq"`
	}
	if err := wsjson.Read(ctx, c, &n); err != nil {
		t.Fatal(err)
	}
	if n.VaultID != v || n.Seq < 1 {
		t.Fatalf("notice: %+v", n)
	}
}

func TestWebSocketFirstMessageAuth(t *testing.T) {
	s := startServer(t, func(h *Server) { h.wsAuthTimeout = 300 * time.Millisecond }, nil)
	a := s.signup("a@example.com")
	v := s.createVault(a)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	silent := dialWS(t, ctx, s)
	start := time.Now()
	if _, _, err := silent.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("a silent socket stayed open: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("closed too late")
	}

	for name, tc := range map[string]struct {
		msg    map[string]any
		status websocket.StatusCode
	}{
		"bogus token":     {map[string]any{"auth": "bogus"}, 4001},
		"subscribe first": {map[string]any{"subscribe": []string{v}}, websocket.StatusPolicyViolation},
	} {
		c := dialWS(t, ctx, s)
		if err := wsjson.Write(ctx, c, tc.msg); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != tc.status {
			t.Fatalf("%s: %v", name, err)
		}
	}

	c := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, c, map[string]any{"auth": a.token}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, c, a, v)
}

func TestWebSocketOutlivesWriteTimeout(t *testing.T) {
	s := startServer(t, nil, func(h *http.Server) {
		h.ReadTimeout, h.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	})
	a := s.signup("a@example.com")
	v := s.createVault(a)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, c, map[string]any{"auth": a.token}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	expectNotice(t, ctx, s, c, a, v)
}

// slowBody sends n chunks of one KiB, one every delay.
type slowBody struct {
	n     int
	delay time.Duration
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.n == 0 {
		return 0, io.EOF
	}
	b.n--
	time.Sleep(b.delay)
	return copy(p, make([]byte, 1024)), nil
}

func TestBlobUploadOutlivesWriteTimeout(t *testing.T) {
	// The server-wide limits stand for the real 60 and 120 seconds, scaled
	// down; a blob transfer has its own.
	s := startServer(t, nil, func(h *http.Server) {
		h.ReadTimeout, h.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	})
	a := s.signup("a@example.com")
	v := s.createVault(a)
	for name, length := range map[string]int64{"known length": 6 << 10, "unknown length": -1} {
		req, _ := http.NewRequest("PUT", s.URL+"/api/v1/vaults/"+v+"/blobs/"+b64(16), &slowBody{n: 6, delay: 200 * time.Millisecond})
		req.ContentLength = length
		req.Header.Set("Authorization", "Bearer "+a.token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		res.Body.Close()
		if res.StatusCode != 201 {
			t.Fatalf("%s: %d", name, res.StatusCode)
		}
	}
}

func TestBlobDownloadOutlivesWriteTimeout(t *testing.T) {
	s := startServer(t, nil, func(h *http.Server) {
		h.ReadTimeout, h.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	})
	a := s.signup("a@example.com")
	v := s.createVault(a)
	// More than the socket buffers hold, so the server is still writing when
	// the client starts to read.
	const size = 32 << 20
	id := b64(16)
	req, _ := http.NewRequest("PUT", s.URL+"/api/v1/vaults/"+v+"/blobs/"+id, strings.NewReader(strings.Repeat("x", size)))
	req.Header.Set("Authorization", "Bearer "+a.token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 201 {
		t.Fatalf("put: %d", res.StatusCode)
	}
	req, _ = http.NewRequest("GET", s.URL+"/api/v1/vaults/"+v+"/blobs/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+a.token)
	if res, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	time.Sleep(time.Second)
	n, err := io.Copy(io.Discard, res.Body)
	if err != nil || n != size {
		t.Fatalf("read %d of %d: %v", n, size, err)
	}
}

func TestBlobTimeout(t *testing.T) {
	for size, want := range map[int64]time.Duration{
		0:          60 * time.Second,
		1:          61 * time.Second,
		64 << 10:   61 * time.Second,
		64<<10 + 1: 62 * time.Second,
		200 << 20:  3260 * time.Second,
		-1:         3260 * time.Second,
		1000 << 20: 3260 * time.Second,
	} {
		if got := blobTimeout(size, 200<<20); got != want {
			t.Errorf("blobTimeout(%d) = %v, want %v", size, got, want)
		}
	}
}
