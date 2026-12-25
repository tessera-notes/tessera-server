package api

import (
	"encoding/json"
	"net/http"

	"github.com/tessera-notes/tessera-server/internal/vaults"
)

func (s *Server) routeSharing() {
	s.mux.HandleFunc("POST /api/v1/vaults/{id}/membership", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Version   int             `json:"version"`
			Record    json.RawMessage `json:"record"`
			Signature string          `json:"signature"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.vaults.AppendMembership(r.Context(), r.PathValue("id"), session(r).UserID, in.Version, in.Record, in.Signature); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/vaults/{id}/epochs", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Epoch     int                   `json:"epoch"`
			Record    json.RawMessage       `json:"record"`
			Signature string                `json:"signature"`
			Envelopes []vaults.UserEnvelope `json:"envelopes"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.vaults.AppendEpoch(r.Context(), r.PathValue("id"), session(r).UserID, in.Epoch, in.Record, in.Signature, in.Envelopes); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/vaults/{id}/grants", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			UserID    string            `json:"userId"`
			Record    json.RawMessage   `json:"record"`
			Signature string            `json:"signature"`
			Envelopes []vaults.Envelope `json:"envelopes"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.vaults.PutGrant(r.Context(), r.PathValue("id"), session(r).UserID, in.UserID, in.Record, in.Signature, in.Envelopes); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/members", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		ms, err := s.vaults.Members(r.PathValue("id"), session(r).UserID)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, 200, ms)
	}))
}
