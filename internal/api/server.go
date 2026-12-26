// Package api serves the HTTP and WebSocket protocol.
package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/auth"
	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/config"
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
}

// New builds the HTTP handler.
func New(cfg config.Config, st *store.Store, b blobs.Store) http.Handler {
	return newServer(cfg, st, b).handler()
}

func newServer(cfg config.Config, st *store.Store, b blobs.Store) *Server {
	s := &Server{cfg: cfg, store: st, mux: http.NewServeMux(), blobs: b, log: slog.Default(), wsAuthTimeout: 10 * time.Second}
	s.admin = admin.New(st, admin.Env{SignupMode: cfg.SignupMode, DefaultQuotaMB: cfg.DefaultQuotaMB})
	s.auth = auth.New(st, s.admin.SignupMode)
	s.vaults = vaults.New(st, b, cfg.MaxFileMB<<20, s.admin.DefaultQuotaMB, cfg.Retention())
	s.hub = ws.NewHub()
	s.routeAuth()
	s.routeVaults()
	s.routeCommits()
	s.routeSharing()
	s.routeInvites()
	s.routeHistory()
	s.routeAdmin()
	s.mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version.Version, "maxFileMB": cfg.MaxFileMB})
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
// safe to allow.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
