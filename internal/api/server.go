// Package api serves the HTTP and WebSocket protocol.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/auth"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
	"github.com/tessera-notes/tessera-server/internal/metrics"
	"github.com/tessera-notes/tessera-server/internal/store"
	"github.com/tessera-notes/tessera-server/internal/vaults"
	"github.com/tessera-notes/tessera-server/internal/version"
	"github.com/tessera-notes/tessera-server/internal/ws"
)

// Server holds what every handler needs.
type Server struct {
	cfg    config.Config
	store  *store.Store
	mux    *http.ServeMux
	auth   *auth.Service
	admin  *admin.Service
	vaults *vaults.Service
	hub    *ws.Hub
	blobs  blobs.Store
	log    *slog.Logger
	// wsAuthTimeout is how long a WebSocket may take to log in.
	wsAuthTimeout time.Duration
	// life ends when the server stops: work that must not end with its
	// request, such as an admin's housekeeping run, runs on it.
	life context.Context
}

// New builds the HTTP handler.
func New(cfg config.Config, st *store.Store, b blobs.Store) http.Handler {
	h, _ := NewWithMetrics(context.Background(), cfg, st, b)
	return h
}

// NewWithMetrics builds the HTTP handler and, when cfg.Metrics is set, the
// handler of the metrics listener; otherwise that one is nil. The metrics
// are never part of the public handler. life ends when the server stops,
// cancelling work that outlives its request.
func NewWithMetrics(life context.Context, cfg config.Config, st *store.Store, b blobs.Store) (public, metricsHandler http.Handler) {
	s := newServer(cfg, st, b)
	s.life = life
	if cfg.Metrics == "" {
		return s.handler(), nil
	}
	m := metrics.New()
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler(s.gauges))
	return m.Middleware(s.handler()), mux
}

// gauges reads the current values the metrics report.
func (s *Server) gauges() (metrics.Gauges, error) {
	g := metrics.Gauges{Connections: s.hub.Count()}
	stats, err := s.admin.Stats()
	if err != nil {
		return g, err
	}
	g.StoredBytes = stats.StoredBytes
	last, err := housekeeping.Last(s.store)
	if err != nil {
		return g, err
	}
	if last != nil {
		g.LastHousekeeping = time.UnixMilli(last.At)
	}
	return g, nil
}

func newServer(cfg config.Config, st *store.Store, b blobs.Store) *Server {
	s := &Server{cfg: cfg, store: st, mux: http.NewServeMux(), blobs: b, log: slog.Default(), wsAuthTimeout: 10 * time.Second, life: context.Background()}
	s.admin = admin.New(st, admin.EnvOf(cfg))
	s.auth = auth.New(st, s.admin.SignupMode)
	s.vaults = vaults.New(st, b, cfg.MaxFileMB<<20, s.admin.DefaultQuotaMB, func() (time.Duration, error) {
		keep, err := s.admin.Periods()
		return keep.Deleted, err
	})
	s.hub = ws.NewHub()
	s.routeAuth()
	s.routeVaults()
	s.routeCommits()
	s.routeSharing()
	s.routeInvites()
	s.routeHistory()
	s.routeAdmin()
	s.routeBackup()
	// The generation lets the app's log-in page tell that the server was
	// restored from a backup since it last synced (no session needed).
	s.mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		gen, err := st.Setting(store.KeyGeneration)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version.Version, "maxFileMB": cfg.MaxFileMB, "generation": gen})
	})
	return s
}

func (s *Server) handler() http.Handler { return cors(s.mux) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// cors lets the app's renderer and WebView (other origins) call the API.
// Requests authenticate with bearer tokens, never cookies, so any origin is
// safe to allow. The backup endpoints are for the backup container, not for
// browsers, so they get no CORS answer.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathBackupCopy || r.URL.Path == pathBackupStatus {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
