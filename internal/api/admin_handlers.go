package api

import (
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

// previewPeriods are the periods in effect, with the query's retentionDays
// and deletedRetentionDays in their place, under the same rules as the
// settings.
func (s *Server) previewPeriods(q url.Values) (config.Periods, error) {
	keep, err := s.admin.Periods()
	if err != nil {
		return keep, err
	}
	for name, period := range map[string]*time.Duration{"retentionDays": &keep.Versions, "deletedRetentionDays": &keep.Deleted} {
		if !q.Has(name) {
			continue
		}
		n, err := strconv.Atoi(q.Get(name))
		if err != nil || n < 1 || n > config.MaxRetentionDays {
			return keep, admin.ErrBadRequest
		}
		*period = admin.Days(n)
	}
	if keep.Deleted < keep.Versions {
		return keep, admin.ErrBadRequest
	}
	return keep, nil
}
