package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/tessera-notes/tessera-server/internal/auth"
)

// maxJSON caps a JSON request body; routes that take more say so.
const maxJSON = 64 << 10

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return readJSONUpTo(w, r, v, maxJSON)
}

func readJSONUpTo(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	return readJSONNoLimit(w, r, v)
}

func readJSONNoLimit(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large")
		} else {
			writeError(w, http.StatusBadRequest, "bad_request")
		}
		return false
	}
	return true
}

func (s *Server) routeAuth() {
	s.mux.HandleFunc("POST /api/v1/auth/prelogin", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email string `json:"email"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		salt, kdf, err := s.auth.Prelogin(in.Email)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"kdfSalt": salt, "kdf": kdf})
	})
	s.mux.HandleFunc("POST /api/v1/auth/signup", func(w http.ResponseWriter, r *http.Request) {
		var in auth.SignupInput
		if !readJSON(w, r, &in) {
			return
		}
		sess, admin, err := s.auth.Signup(r.Context(), s.clientIP(r), in)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"token": sess.Token, "userId": sess.UserID, "deviceId": sess.DeviceID, "isAdmin": admin})
	})
	s.mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email   string      `json:"email"`
			AuthKey string      `json:"authKey"`
			Device  auth.Device `json:"device"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		res, err := s.auth.Login(r.Context(), s.clientIP(r), in.Email, in.AuthKey, in.Device)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, res)
	})
	s.mux.HandleFunc("POST /api/v1/auth/recover/start", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email        string `json:"email"`
			RecoveryAuth string `json:"recoveryAuth"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		res, err := s.auth.RecoverStart(r.Context(), s.clientIP(r), in.Email, in.RecoveryAuth)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, res)
	})
	s.mux.HandleFunc("POST /api/v1/auth/recover/finish", func(w http.ResponseWriter, r *http.Request) {
		var in auth.RecoverFinishInput
		if !readJSON(w, r, &in) {
			return
		}
		userID, err := s.auth.RecoverFinish(r.Context(), in)
		if err != nil {
			s.fail(w, err)
			return
		}
		// The sessions are gone; their sockets close now rather than at
		// their next session check.
		s.hub.DropUser(userID)
		w.WriteHeader(http.StatusNoContent)
	})
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		if err := s.auth.Logout(session(r)); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/password", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in auth.PasswordInput
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.auth.ChangePassword(r.Context(), session(r), in); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/secrets", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			AuthKey string `json:"authKey"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		res, err := s.auth.Secrets(r.Context(), session(r), in.AuthKey)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, res)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/next-key", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in auth.NextKeyInput
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.auth.SetNextKey(r.Context(), session(r), in); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/keys", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in auth.KeysInput
		// Room for a 1 MiB keyring (about 1.4 MB of base64url) and the keys.
		r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
		if !readJSONNoLimit(w, r, &in) {
			return
		}
		if err := s.auth.ReplaceKeys(r.Context(), session(r), in); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/recovery/confirm", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			RecoveryAuth string `json:"recoveryAuth"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.auth.ConfirmRecovery(r.Context(), session(r), in.RecoveryAuth); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("POST /api/v1/auth/recovery/replace", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in auth.RecoveryInput
		if !readJSON(w, r, &in) {
			return
		}
		if err := s.auth.ReplaceRecovery(r.Context(), session(r), in); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.HandleFunc("GET /api/v1/me", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.auth.Me(session(r))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, u)
	}))
	s.mux.HandleFunc("GET /api/v1/devices", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		d, err := s.auth.Devices(session(r))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, d)
	}))
	s.mux.HandleFunc("DELETE /api/v1/devices/{id}", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		if err := s.auth.DeleteDevice(session(r), r.PathValue("id")); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}
