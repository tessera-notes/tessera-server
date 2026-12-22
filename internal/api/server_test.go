package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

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
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !body.OK || body.Version == "" || body.MaxFileMB != 200 {
		t.Fatalf("bad health: %d %+v", res.StatusCode, body)
	}
}
