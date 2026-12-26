package api

import (
	"net/http"

	"github.com/tessera-notes/tessera-server/internal/vaults"
	"github.com/tessera-notes/tessera-server/internal/ws"
)

func (s *Server) routeInvites() {
	s.mux.HandleFunc("POST /api/v1/vaults/{id}/invites", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID         string `json:"id"`
			Role       string `json:"role"`
			ExpiresAt  int64  `json:"expiresAt"`
			SealedKeys string `json:"sealedKeys"`
		}
		// The sealed keys alone may be 64 KiB.
		if !readJSONUpTo(w, r, &in, 128<<10) {
			return
		}
		if err := s.vaults.CreateInvite(r.Context(), r.PathValue("id"), session(r).UserID, in.ID, in.Role, in.ExpiresAt, in.SealedKeys); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/invites", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		l, err := s.vaults.ListInvites(r.PathValue("id"), session(r).UserID)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, l)
	}))
	s.mux.HandleFunc("DELETE /api/v1/vaults/{id}/invites/{inviteId}", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		if err := s.vaults.DeleteInvite(r.Context(), r.PathValue("id"), session(r).UserID, r.PathValue("inviteId")); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("GET /api/v1/invites/{id}", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		info, err := s.vaults.GetInvite(r.Context(), r.PathValue("id"))
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, info)
	}))
	s.mux.HandleFunc("POST /api/v1/invites/{id}/accept", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in vaults.AcceptInput
		if !readJSONUpTo(w, r, &in, 1<<20) {
			return
		}
		vaultID, head, err := s.vaults.AcceptInvite(r.Context(), session(r).UserID, r.PathValue("id"), in)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		s.hub.PublishEvent(vaultID, head, ws.EventInviteAccepted)
		w.WriteHeader(http.StatusNoContent)
	}))
}
