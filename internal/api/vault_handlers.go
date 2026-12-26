package api

import (
	"errors"
	"io"
	"io/fs"
	"net/http"

	"github.com/tessera-notes/tessera-server/internal/vaults"
)

// vaultErr converts vault service errors to the shared API errors.
func vaultErr(err error) error {
	switch {
	case errors.Is(err, vaults.ErrNotFound):
		return errNotFound
	case errors.Is(err, vaults.ErrExists):
		return errExists
	case errors.Is(err, vaults.ErrBadRequest):
		return errBadRequest
	case errors.Is(err, vaults.ErrForbidden):
		return errForbidden
	case errors.Is(err, vaults.ErrStale):
		return errStale
	case errors.Is(err, vaults.ErrAlreadyMember):
		return errAlreadyMember
	case errors.Is(err, vaults.ErrUsed):
		return errUsed
	case errors.Is(err, vaults.ErrExpired):
		return errExpired
	case errors.Is(err, vaults.ErrTooLarge):
		return errTooLarge
	case errors.Is(err, vaults.ErrQuotaExceeded):
		return errQuotaExceeded
	}
	return err
}

func (s *Server) routeVaults() {
	s.mux.HandleFunc("GET /api/v1/vaults", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		list, err := s.vaults.List(session(r).UserID)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, list)
	}))
	s.mux.HandleFunc("POST /api/v1/vaults", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in vaults.CreateInput
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.vaults.Create(r.Context(), session(r).UserID, in); err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, 200, map[string]string{"id": in.ID})
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/keys", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		k, err := s.vaults.Keys(r.PathValue("id"), session(r).UserID)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, 200, k)
	}))
	s.mux.HandleFunc("PUT /api/v1/vaults/{id}/blobs/{blob}", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		s.blobDeadlines(w, r.ContentLength)
		size, err := s.vaults.PutBlob(r.PathValue("id"), session(r).UserID, r.PathValue("blob"), r.Body, r.ContentLength)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/blobs/{blob}", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		rc, err := s.vaults.OpenBlob(r.PathValue("id"), session(r).UserID, r.PathValue("blob"))
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		defer rc.Close()
		size := int64(-1)
		if f, ok := rc.(interface{ Stat() (fs.FileInfo, error) }); ok {
			if info, err := f.Stat(); err == nil {
				size = info.Size()
			}
		}
		s.blobDeadlines(w, size)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.Copy(w, rc)
	}))
}
