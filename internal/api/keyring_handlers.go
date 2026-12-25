package api

import "net/http"

func (s *Server) routeHistory() {
	s.mux.HandleFunc("GET /api/v1/me/keyring", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		k, err := s.vaults.GetKeyring(session(r).UserID)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, k)
	}))
	s.mux.HandleFunc("PUT /api/v1/me/keyring", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			BaseVersion int64  `json:"baseVersion"`
			Data        string `json:"data"`
		}
		// 1 MiB of data is about 1.4 MB of base64url.
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if !readJSONNoLimit(w, r, &in) {
			return
		}
		k, err := s.vaults.PutKeyring(session(r).UserID, in.BaseVersion, in.Data)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, k)
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/files/{fileId}/versions", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		l, err := s.vaults.Versions(r.PathValue("id"), session(r).UserID, r.PathValue("fileId"))
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, l)
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/deleted", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		l, err := s.vaults.Deleted(r.PathValue("id"), session(r).UserID)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusOK, l)
	}))
}
