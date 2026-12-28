package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/config"
	"github.com/tessera-notes/tessera-server/internal/housekeeping"
)

func (s *Server) routeAdmin() {
	s.mux.HandleFunc("GET /api/v1/admin/users", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		users, err := s.admin.Users()
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, users)
	}))
	s.mux.HandleFunc("PATCH /api/v1/admin/users/{id}", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var in admin.UserInput
		if !readJSON(w, r, &in) {
			return
		}
		id := r.PathValue("id")
		u, err := s.admin.UpdateUser(r.Context(), session(r).UserID, id, in)
		if err != nil {
			s.fail(w, err)
			return
		}
		if in.Disabled != nil && *in.Disabled {
			// The sessions are gone; their sockets close now rather than
			// at their next session check.
			s.hub.DropUser(id)
		}
		writeJSON(w, http.StatusOK, u)
	}))
	s.mux.HandleFunc("GET /api/v1/admin/users/{id}/delete-preview", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.admin.DeletePreview(r.Context(), r.PathValue("id"))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	}))
	s.mux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ConfirmEmail string `json:"confirmEmail"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		id := r.PathValue("id")
		d, err := s.admin.DeleteUser(r.Context(), session(r).UserID, id, in.ConfirmEmail)
		if err != nil {
			s.fail(w, err)
			return
		}
		// The sessions are gone; their sockets close now.
		s.hub.DropUser(id)
		// The rows are gone: the files follow, as housekeeping's do, even if
		// the admin stops waiting. Files left (blob deletion paused, a disk
		// error, a crash) have no rows, so a later sweep removes them.
		files := make([]housekeeping.File, len(d.Files))
		for i, f := range d.Files {
			files[i] = housekeeping.File{Vault: f.Vault, ID: f.ID}
		}
		left, diskErrs, err := housekeeping.RemoveFiles(s.life, s.store, s.blobs, files, time.Now())
		if err != nil || len(diskErrs) > 0 {
			s.log.Warn("deleted account's blob files not all removed", "err", errors.Join(append(diskErrs, err)...))
		}
		s.log.Info("account deleted", "user", id, "vaults", len(d.Vaults), "blobs", len(d.Files), "filesLeft", left)
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("GET /api/v1/admin/settings", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		set, err := s.admin.Settings()
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, set)
	}))
	s.mux.HandleFunc("PATCH /api/v1/admin/settings", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var in admin.SettingsInput
		if !readJSON(w, r, &in) {
			return
		}
		set, err := s.admin.UpdateSettings(r.Context(), in)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, set)
	}))
	s.mux.HandleFunc("POST /api/v1/admin/signup-codes", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Note string `json:"note"`
			Days int    `json:"days"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		c, err := s.admin.CreateSignupCode(in.Note, in.Days)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}))
	s.mux.HandleFunc("GET /api/v1/admin/signup-codes", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		codes, err := s.admin.SignupCodes()
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, codes)
	}))
	s.mux.HandleFunc("POST /api/v1/admin/housekeeping", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		// A run can take longer than the response's time limit, or than
		// the admin waits: it goes on to its end, and only stopping the
		// server cancels it.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
			s.log.Warn("cannot lift the write deadline", "err", err)
		}
		keep, err := s.admin.Periods()
		if err != nil {
			s.fail(w, err)
			return
		}
		rep, err := housekeeping.Run(s.life, s.store, s.blobs, time.Now(), keep)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}))
	s.mux.HandleFunc("GET /api/v1/admin/housekeeping/preview", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		keep, err := s.previewPeriods(r.URL.Query())
		if err != nil {
			s.fail(w, err)
			return
		}
		p, err := housekeeping.MakePreview(r.Context(), s.store, time.Now(), keep)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	}))
	s.mux.HandleFunc("GET /api/v1/admin/stats", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		st, err := s.admin.Stats()
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))
	s.mux.HandleFunc("DELETE /api/v1/admin/signup-codes/{id}", s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		if err := s.admin.DeleteSignupCode(r.PathValue("id")); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// previewPeriods are the periods that the query's retentionDays and
// deletedRetentionDays would put in effect if set.
func (s *Server) previewPeriods(q url.Values) (config.Periods, error) {
	var versions, deleted *int
	for name, value := range map[string]**int{"retentionDays": &versions, "deletedRetentionDays": &deleted} {
		if !q.Has(name) {
			continue
		}
		n, err := strconv.Atoi(q.Get(name))
		if err != nil || n < 1 || n > config.MaxRetentionDays {
			return config.Periods{}, admin.ErrBadRequest
		}
		*value = &n
	}
	return s.admin.PreviewPeriods(versions, deleted)
}
