package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/store"
)

func TestHealth(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(newHandler(t, config.Defaults(), st))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		OK        bool   `json:"ok"`
		Version   string `json:"version"`
		MaxFileMB int64  `json:"maxFileMB"`
		// The app's log-in page compares it with the one it synced with,
		// to tell that the server was restored from a backup.
		Generation string `json:"generation"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !body.OK || body.Version == "" || body.MaxFileMB != 200 {
		t.Fatalf("bad health: %d %+v", res.StatusCode, body)
	}
	gen, err := st.Setting(store.KeyGeneration)
	if err != nil || gen == "" || body.Generation != gen {
		t.Fatalf("health generation %q, stored %q (%v)", body.Generation, gen, err)
	}
	// A restore replaces the generation: health reports the new one.
	if err := st.SetSetting(store.KeyGeneration, "restored-generation"); err != nil {
		t.Fatal(err)
	}
	res2, err := http.Get(srv.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	var again struct {
		Generation string `json:"generation"`
	}
	if err := json.NewDecoder(res2.Body).Decode(&again); err != nil || again.Generation != "restored-generation" {
		t.Fatalf("health after a restore: %+v (%v)", again, err)
	}
}

// Counting requests must not get in the way of the WebSocket upgrade.
func TestWebSocketWithMetricsOn(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.Metrics = "127.0.0.1:0" })
	a := s.signup("a@example.com")
	v := s.createVault(a)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := dialWS(t, ctx, s)
	if err := wsjson.Write(ctx, c, map[string]any{"auth": a.token}); err != nil {
		t.Fatal(err)
	}
	expectNotice(t, ctx, s, c, a, v)
}
