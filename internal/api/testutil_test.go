package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

type testServer struct {
	*httptest.Server
	store     *store.Store
	setupCode string
	dataDir   string
	t         *testing.T
}

func newTestServer(t *testing.T, mutate ...func(*config.Config)) *testServer {
	t.Helper()
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	for _, m := range mutate {
		m(&cfg)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := st.EnsureSetupCode(slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`Setup code: (\S+)`).FindStringSubmatch(buf.String())[1]
	srv := httptest.NewServer(newHandler(t, cfg, st))
	t.Cleanup(func() { srv.Close(); st.Close() })
	return &testServer{Server: srv, store: st, setupCode: code, dataDir: cfg.DataDir, t: t}
}

func b64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
}

func (s *testServer) do(method, path, token string, body any) resp {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		if b, ok := body.([]byte); ok {
			rd = bytes.NewReader(b)
		} else {
			j, _ := json.Marshal(body)
			rd = bytes.NewReader(j)
		}
	}
	req, _ := http.NewRequest(method, s.URL+"/api/v1"+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, raw: raw}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

type account struct {
	email, authKey, token, userID, deviceID string
}

func signupBody(email, authKey, setupCode string) map[string]any {
	b := map[string]any{
		"email": email, "kdfSalt": b64(16),
		"kdf":     map[string]any{"alg": "argon2id13", "memKiB": 65536, "ops": 3, "par": 1},
		"authKey": authKey, "boxPublic": b64(32), "signPublic": b64(32),
		"encPrivateMaster": b64(136), "encPrivateRecovery": b64(136), "recoveryAuth": b64(32),
		"device": map[string]any{"name": "Laptop", "platform": "linux"},
	}
	if setupCode != "" {
		b["setupCode"] = setupCode
	}
	return b
}

// signup creates an account; the first one on the server uses the setup code.
func (s *testServer) signup(email string) account {
	s.t.Helper()
	key := b64(32)
	n, _ := s.store.UserCount()
	code := ""
	if n == 0 {
		code = s.setupCode
	}
	r := s.do("POST", "/auth/signup", "", signupBody(email, key, code))
	if r.status != 200 {
		s.t.Fatalf("signup %s: %d %s", email, r.status, r.raw)
	}
	return account{email: email, authKey: key, token: r.body["token"].(string), userID: r.body["userId"].(string), deviceID: r.body["deviceId"].(string)}
}

func (s *testServer) login(a account, device string) resp {
	return s.do("POST", "/auth/login", "", map[string]any{"email": a.email, "authKey": a.authKey, "device": map[string]any{"name": device, "platform": "android"}})
}

func newHandler(t *testing.T, cfg config.Config, st *store.Store) http.Handler {
	return New(cfg, st, blobs.NewDisk(filepath.Join(cfg.DataDir, "blobs")))
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func jsonMarshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func newBlobs(cfg config.Config) blobs.Store {
	return blobs.NewDisk(filepath.Join(cfg.DataDir, "blobs"))
}
