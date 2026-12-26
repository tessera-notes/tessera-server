package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/tessera-notes/tessera-server/internal/auth"
)

type ctxKey int

const sessionKey ctxKey = 0

// RequireSession rejects requests without a valid session token and puts the
// session (user id, device id) in the request context.
func (s *Server) RequireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" || token == r.Header.Get("Authorization") {
			token = ""
		}
		if token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		sess, err := s.auth.Authenticate(token)
		if err != nil {
			s.fail(w, err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
}

func session(r *http.Request) auth.Session { return r.Context().Value(sessionKey).(auth.Session) }

// fail maps service errors to protocol responses.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var ve auth.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, "bad_request")
	case errors.Is(err, auth.ErrSetupCodeRequired), errors.Is(err, auth.ErrSignupClosed), errors.Is(err, errForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, auth.ErrEmailTaken), errors.Is(err, errExists), errors.Is(err, errStale), errors.Is(err, errAlreadyMember), errors.Is(err, errUsed), errors.Is(err, auth.ErrAlreadySet), errors.Is(err, auth.ErrStale):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errExpired):
		writeError(w, http.StatusGone, err.Error())
	case errors.Is(err, auth.ErrBadCredentials), errors.Is(err, auth.ErrRevoked):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, auth.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, errBadRequest):
		writeError(w, http.StatusBadRequest, "bad_request")
	case errors.Is(err, errTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	default:
		s.log.Error("request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal")
	}
}

var (
	errForbidden     = errors.New("forbidden")
	errExists        = errors.New("exists")
	errNotFound      = errors.New("not_found")
	errBadRequest    = errors.New("bad_request")
	errTooLarge      = errors.New("too_large")
	errStale         = errors.New("stale")
	errAlreadyMember = errors.New("already_member")
	errUsed          = errors.New("used")
	errExpired       = errors.New("expired")
)
