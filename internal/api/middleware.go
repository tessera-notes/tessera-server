package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/tessera-notes/tessera-server/internal/admin"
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
		sess.IP = s.clientIP(r)
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
}

// RequireAdmin is RequireSession for enabled admins only; others get 403
// forbidden. Admin rights are read on every request.
func (s *Server) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		ok, err := s.admin.IsAdmin(session(r).UserID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !ok {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	})
}

func session(r *http.Request) auth.Session { return r.Context().Value(sessionKey).(auth.Session) }

// clientIP is the address a request is rate limited by: the remote address,
// or, when that is a trusted proxy, the last hop of X-Forwarded-For that is
// not one. Anything a client put in the header itself comes before the hops
// the proxies added, so it is never reached.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, ok := parseIP(host)
	if !ok {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trustedProxy(ip); i-- {
		next, ok := parseIP(strings.TrimSpace(hops[i]))
		if !ok {
			break
		}
		ip = next
	}
	return ip.String()
}

func parseIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		ip = ap.Addr()
	}
	return ip.Unmap().WithZone(""), true
}

func (s *Server) trustedProxy(ip netip.Addr) bool {
	return slices.ContainsFunc(s.cfg.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// blobTimeout is how long a blob of size bytes may take to transfer: a
// minute and a second for every 64 KiB, the slowest speed the client waits
// for. A size that is unknown or over max
// counts as max.
func blobTimeout(size, max int64) time.Duration {
	if size < 0 || size > max {
		size = max
	}
	const chunk = 64 << 10
	return time.Minute + time.Duration((size+chunk-1)/chunk)*time.Second
}

// blobDeadlines replaces the server-wide time limits of this request with
// those of a blob transfer. The write deadline covers the upload too: the
// answer is written after the body has arrived.
func (s *Server) blobDeadlines(w http.ResponseWriter, size int64) {
	end := time.Now().Add(blobTimeout(size, s.cfg.MaxFileMB<<20))
	s.setDeadlines(w, end)
}

// setDeadlines sets the connection's read and write deadlines; the zero time
// removes them.
func (s *Server) setDeadlines(w http.ResponseWriter, end time.Time) {
	rc := http.NewResponseController(w)
	if err := errors.Join(rc.SetReadDeadline(end), rc.SetWriteDeadline(end)); err != nil {
		s.log.Warn("cannot set the request deadlines", "err", err)
	}
}

// fail maps service errors to protocol responses.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var ve auth.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, "bad_request")
	case errors.Is(err, auth.ErrSetupCodeRequired), errors.Is(err, auth.ErrSignupClosed), errors.Is(err, auth.ErrBadSignupCode),
		errors.Is(err, auth.ErrAccountDisabled), errors.Is(err, errForbidden), errors.Is(err, admin.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, admin.ErrLastAdmin), errors.Is(err, admin.ErrSelf):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, auth.ErrEmailTaken), errors.Is(err, errExists), errors.Is(err, errStale), errors.Is(err, errAlreadyMember), errors.Is(err, errUsed), errors.Is(err, auth.ErrAlreadySet), errors.Is(err, auth.ErrStale), errors.Is(err, auth.ErrRecoveryChanged):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errExpired):
		writeError(w, http.StatusGone, err.Error())
	case errors.Is(err, auth.ErrBadCredentials), errors.Is(err, auth.ErrRevoked), errors.Is(err, auth.ErrBadResetToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, auth.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, errNotFound), errors.Is(err, admin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, errBadRequest), errors.Is(err, admin.ErrBadRequest):
		writeError(w, http.StatusBadRequest, "bad_request")
	case errors.Is(err, errTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	case errors.Is(err, errQuotaExceeded):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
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
	errQuotaExceeded = errors.New("quota_exceeded")
)
