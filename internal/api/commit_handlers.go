package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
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

// serveWS authenticates with the token query parameter, then forwards
// notices for the vaults the device subscribes to. The session is checked
// again every 30 seconds; a revoked session closes the socket with 4001.
func (s *Server) serveWS(w http.ResponseWriter, r *http.Request) {
	sess, err := s.auth.Authenticate(r.URL.Query().Get("token"))
	if err != nil {
		s.fail(w, err)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	sub := s.hub.Subscribe(nil)
	defer s.hub.Unsubscribe(sub)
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
		case <-ticker.C:
			if _, err := s.auth.Authenticate(sess.Token); err != nil {
				c.Close(4001, "session_revoked")
				return
			}
		}
	}
}
