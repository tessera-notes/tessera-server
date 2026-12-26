// Package metrics counts requests and writes them, with a few gauges, in the
// Prometheus text format. Its only labels are route patterns and status
// codes, never anything a request carries.
package metrics

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Gauges are the values read when the metrics are scraped.
type Gauges struct {
	// Connections is the number of logged in WebSockets.
	Connections int
	StoredBytes int64
	// LastHousekeeping is zero when housekeeping never ran.
	LastHousekeeping time.Time
}

type requestKey struct {
	route string
	code  int
}

// Metrics holds the request counters.
type Metrics struct {
	mu       sync.Mutex
	requests map[requestKey]int64
	seconds  map[string]float64
}

// New returns empty counters.
func New() *Metrics {
	return &Metrics{requests: map[requestKey]int64{}, seconds: map[string]float64{}}
}

// Middleware counts the requests next answers. next must be, or lead to, an
// http.ServeMux that serves the request it is given, so that the request's
// Pattern is set when it returns.
func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		m.observe(route(r.Pattern), rec.status(), time.Since(start))
	})
}

// route is the label of a mux pattern. All routes are registered with a
// method; for some redirects the mux reports a path instead of a pattern,
// which may hold ids and so is not used.
func route(pattern string) string {
	method, _, ok := strings.Cut(pattern, " ")
	if !ok || strings.Contains(method, "/") {
		return "unmatched"
	}
	return pattern
}

func (m *Metrics) observe(route string, code int, took time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[requestKey{route, code}]++
	// An upgraded connection lasts as long as the socket, which says
	// nothing about how fast the server answers.
	if code != http.StatusSwitchingProtocols {
		m.seconds[route] += took.Seconds()
	}
}

// recorder notes the status code of a response.
type recorder struct {
	http.ResponseWriter
	code int
}

func (r *recorder) WriteHeader(code int) {
	// Informational responses other than the upgrade precede the answer.
	if r.code == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *recorder) status() int {
	if r.code == 0 {
		return http.StatusOK
	}
	return r.code
}

// Unwrap lets the WebSocket upgrade and http.ResponseController reach the
// connection.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Handler serves the metrics, asking gauges for the current values.
func (m *Metrics) Handler(gauges func() (Gauges, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		g, err := gauges()
		if err != nil {
			slog.Error("metrics failed", "err", err)
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		var b bytes.Buffer
		m.write(&b)
		last := 0.0
		if !g.LastHousekeeping.IsZero() {
			last = float64(g.LastHousekeeping.UnixMilli()) / 1000
		}
		family(&b, "tessera_ws_connections", "gauge", "Logged in WebSocket connections.")
		fmt.Fprintf(&b, "tessera_ws_connections %d\n", g.Connections)
		family(&b, "tessera_stored_bytes", "gauge", "Bytes of stored blobs.")
		fmt.Fprintf(&b, "tessera_stored_bytes %d\n", g.StoredBytes)
		family(&b, "tessera_housekeeping_last_run_timestamp_seconds", "gauge", "When housekeeping last ran, 0 if never.")
		fmt.Fprintf(&b, "tessera_housekeeping_last_run_timestamp_seconds %s\n", float(last))
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	})
}

func (m *Metrics) write(b *bytes.Buffer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]requestKey, 0, len(m.requests))
	for k := range m.requests {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b requestKey) int {
		if c := strings.Compare(a.route, b.route); c != 0 {
			return c
		}
		return a.code - b.code
	})
	family(b, "tessera_http_requests_total", "counter", "Requests answered, by route and status code.")
	for _, k := range keys {
		fmt.Fprintf(b, "tessera_http_requests_total{route=\"%s\",code=\"%d\"} %d\n", escape.Replace(k.route), k.code, m.requests[k])
	}
	routes := make([]string, 0, len(m.seconds))
	for r := range m.seconds {
		routes = append(routes, r)
	}
	slices.Sort(routes)
	family(b, "tessera_http_request_seconds_sum", "counter", "Seconds spent answering requests, by route.")
	for _, r := range routes {
		fmt.Fprintf(b, "tessera_http_request_seconds_sum{route=\"%s\"} %s\n", escape.Replace(r), float(m.seconds[r]))
	}
}

// escape quotes a label value.
var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func float(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func family(b *bytes.Buffer, name, kind, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}
