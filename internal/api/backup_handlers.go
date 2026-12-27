package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
	"github.com/tessera-notes/tessera-server/internal/backup"
)

const (
	pathBackupCopy   = "/api/v1/admin/backup-copy"
	pathBackupStatus = "/api/v1/admin/backup-status"
)

// routeBackup adds the endpoints of the backup container, when a token is
// set for it; otherwise they do not exist.
func (s *Server) routeBackup() {
	if s.cfg.BackupToken == "" {
		return
	}
	s.mux.HandleFunc("POST "+pathBackupCopy, s.requireBackupToken(func(w http.ResponseWriter, r *http.Request) {
		// Copying a large database takes longer than the response's limit.
		s.setDeadlines(w, time.Time{})
		file, prune, err := backup.ToFolder(r.Context(), s.cfg.DataDir)
		if errors.Is(err, backup.ErrRunning) {
			writeError(w, http.StatusConflict, "backup_running")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if prune != nil {
			s.log.Warn("cannot remove earlier backup copies", "err", prune)
		}
		writeJSON(w, http.StatusOK, map[string]string{"file": file})
	}))
	s.mux.HandleFunc("POST "+pathBackupStatus, s.requireBackupToken(func(w http.ResponseWriter, r *http.Request) {
		var in admin.BackupInput
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.admin.RecordBackup(in, time.Now()); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// requireBackupToken rejects requests without the backup token. Sessions do
// not count here, and the token is no session.
func (s *Server) requireBackupToken(next http.HandlerFunc) http.HandlerFunc {
	// Hashes have one length, so the comparison's time tells nothing about
	// the token, its length included.
	want := sha256.Sum256([]byte(s.cfg.BackupToken))
	return func(w http.ResponseWriter, r *http.Request) {
		token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(token))
		if !bearer || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}
