package metrics

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(t *testing.T, m *Metrics, g func() (Gauges, error)) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler(g).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Code, w.Body.String()
}

func TestMetricsRoutesHaveNoIDs(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vaults/{id}", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("x")) })
	mux.HandleFunc("DELETE /api/v1/vaults/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/v1/tree/", func(w http.ResponseWriter, r *http.Request) {})
	m := New()
	h := m.Middleware(mux)
	for _, req := range [][2]string{
		{"GET", "/api/v1/vaults/SECRET1"},
		{"GET", "/api/v1/vaults/SECRET2"},
		{"DELETE", "/api/v1/vaults/SECRET3"},
		{"GET", "/nothing/SECRET4"},
		{"PUT", "/api/v1/vaults/SECRET5"},
		{"GET", "/api//v1/vaults/SECRET6"},
		{"GET", "/api/v1/tree"},
		{"CONNECT", "/api/v1/tree"},
		{"SECRET7", "/api/v1/vaults/x"},
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(req[0], req[1], nil))
	}
	code, out := scrape(t, m, func() (Gauges, error) {
		return Gauges{Connections: 3, StoredBytes: 4096, LastHousekeeping: time.UnixMilli(1766400000500)}, nil
	})
	if code != 200 {
		t.Fatalf("scrape: %d %s", code, out)
	}
	if strings.Contains(out, "SECRET") {
		t.Fatalf("an id in the metrics:\n%s", out)
	}
	for _, want := range []string{
		`tessera_http_requests_total{route="GET /api/v1/vaults/{id}",code="200"} 2`,
		`tessera_http_requests_total{route="DELETE /api/v1/vaults/{id}",code="204"} 1`,
		`tessera_http_requests_total{route="unmatched",code="404"} 1`,
		`tessera_http_request_seconds_sum{route="GET /api/v1/vaults/{id}"} `,
		"tessera_ws_connections 3\n",
		"tessera_stored_bytes 4096\n",
		"tessera_housekeeping_last_run_timestamp_seconds 1766400000.5\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMetricsGaugeFailureAndNeverRun(t *testing.T) {
	m := New()
	if _, out := scrape(t, m, func() (Gauges, error) { return Gauges{}, nil }); !strings.Contains(out, "tessera_housekeeping_last_run_timestamp_seconds 0\n") {
		t.Fatalf("never run:\n%s", out)
	}
	if code, _ := scrape(t, m, func() (Gauges, error) { return Gauges{}, errors.New("db") }); code != 500 {
		t.Fatalf("a failed gauge: %d", code)
	}
}
