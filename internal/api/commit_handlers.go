package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/tessera-notes/tessera-server/internal/auth"
	"github.com/tessera-notes/tessera-server/internal/vaults"
)

func (s *Server) routeCommits() {
	s.mux.HandleFunc("POST /api/v1/vaults/{id}/commit", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Changes []vaults.ChangeInput `json:"changes"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
		if !readJSONNoLimit(w, r, &in) {
			return
		}
		sess := session(r)
		vaultID := r.PathValue("id")
		results, head, err := s.vaults.Commit(r.Context(), vaultID, sess.UserID, sess.DeviceID, in.Changes)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		if head > 0 {
			s.hub.Publish(vaultID, head)
		}
		writeJSON(w, 200, map[string]any{"results": results})
	}))
	s.mux.HandleFunc("GET /api/v1/vaults/{id}/changes", s.RequireSession(func(w http.ResponseWriter, r *http.Request) {
		since, err1 := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		limit := 500
		var err2 error
		if l := r.URL.Query().Get("limit"); l != "" {
			limit, err2 = strconv.Atoi(l)
		}
		if err1 != nil || err2 != nil {
			writeError(w, 400, "bad_request")
			return
		}
		changes, head, err := s.vaults.Changes(r.PathValue("id"), session(r).UserID, since, limit)
		if err != nil {
			s.fail(w, vaultErr(err))
			return
		}
		writeJSON(w, 200, map[string]any{"changes": changes, "headSeq": head})
	}))
	s.mux.HandleFunc("GET /api/v1/ws", s.serveWS)
}

// serveWS logs the device in with its first message, {"auth": "<token>"},
// then forwards notices for the vaults it subscribes to. The session is
// checked again every 30 seconds; a revoked session closes the socket with
// 4001, and so, at once, does disabling the account. A token query parameter
// still logs in before the upgrade (deprecated: a URL ends up in proxy
// logs).
func (s *Server) serveWS(w http.ResponseWriter, r *http.Request) {
	var sess auth.Session
	token := r.URL.Query().Get("token")
	if token != "" {
		var err error
		if sess, err = s.auth.Authenticate(token); err != nil {
			s.fail(w, err)
			return
		}
	}
	// The socket stays open: none of the HTTP time limits apply to it.
	s.setDeadlines(w, time.Time{})
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	if token == "" {
		var ok bool
		if sess, ok = s.loginSocket(r.Context(), c); !ok {
			return
		}
	}
	sub := s.hub.Subscribe(sess.UserID, nil)
	defer s.hub.Unsubscribe(sub)
	// Disabling an account drops its subscriptions after the change
	// commits; checking the session again once subscribed means a socket
	// that logged in just before cannot slip past both.
	if !s.socketSessionValid(c, sess) {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		for {
			var msg struct {
				Subscribe []string `json:"subscribe"`
			}
			if err := wsjson.Read(ctx, c, &msg); err != nil {
				return
			}
			if len(msg.Subscribe) > 1000 {
				msg.Subscribe = msg.Subscribe[:1000]
			}
			s.hub.Add(sub, s.vaults.MemberVaults(sess.UserID, msg.Subscribe))
		}
	}()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-sub.C:
			wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
			err := wsjson.Write(wctx, c, n)
			wcancel()
			if err != nil {
				return
			}
		case <-sub.Dropped:
			c.Close(4001, "session_revoked")
			return
		case <-ticker.C:
			if !s.socketSessionValid(c, sess) {
				return
			}
		}
	}
}

// socketSessionValid checks the socket's session again, closing the socket
// when it is no longer valid.
func (s *Server) socketSessionValid(c *websocket.Conn, sess auth.Session) bool {
	_, err := s.auth.Authenticate(sess.Token)
	switch {
	case errors.Is(err, auth.ErrRevoked):
		c.Close(4001, "session_revoked")
	case err != nil:
		s.log.Error("socket session check failed", "err", err)
		c.Close(websocket.StatusInternalError, "internal")
	default:
		return true
	}
	return false
}

// loginSocket reads the login message and returns its session, or closes the
// socket.
func (s *Server) loginSocket(ctx context.Context, c *websocket.Conn) (auth.Session, bool) {
	ctx, cancel := context.WithTimeout(ctx, s.wsAuthTimeout)
	defer cancel()
	var msg struct {
		Auth string `json:"auth"`
	}
	// Running out of time closes the connection.
	if err := wsjson.Read(ctx, c, &msg); err != nil {
		return auth.Session{}, false
	}
	if msg.Auth == "" {
		c.Close(websocket.StatusPolicyViolation, "auth_required")
		return auth.Session{}, false
	}
	sess, err := s.auth.Authenticate(msg.Auth)
	switch {
	case errors.Is(err, auth.ErrRevoked):
		c.Close(4001, "session_revoked")
	case err != nil:
		s.log.Error("socket login failed", "err", err)
		c.Close(websocket.StatusInternalError, "internal")
	default:
		return sess, true
	}
	return auth.Session{}, false
}
