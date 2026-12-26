// Package ws fans out "vault changed" notices to connected devices.
package ws

import "sync"

// Notice tells a device that a vault has something new: a change, or the
// event it names.
type Notice struct {
	VaultID string `json:"vaultId"`
	Seq     int64  `json:"seq"`
	// Event is empty for a commit. Seq is then the vault's head, which an
	// event does not move.
	Event string `json:"event,omitempty"`
}

// Events a notice can name.
const (
	// EventInviteAccepted says a vault has a new pending member to activate.
	EventInviteAccepted = "invite-accepted"
	// EventKeyChange says a member posted a key-change request for the
	// owner to accept.
	EventKeyChange = "key-change"
)

// Sub is one subscriber; read notices from C.
type Sub struct {
	C      chan Notice
	vaults map[string]bool
}

// Hub keeps subscribers per vault.
type Hub struct {
	mu   sync.Mutex
	subs map[*Sub]bool
}

// NewHub returns an empty hub.
func NewHub() *Hub { return &Hub{subs: map[*Sub]bool{}} }

// Subscribe registers interest in vaults.
func (h *Hub) Subscribe(vaults []string) *Sub {
	s := &Sub{C: make(chan Notice, 64), vaults: map[string]bool{}}
	for _, v := range vaults {
		s.vaults[v] = true
	}
	h.mu.Lock()
	h.subs[s] = true
	h.mu.Unlock()
	return s
}

// Add extends a subscription with more vaults.
func (h *Hub) Add(s *Sub, vaults []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, v := range vaults {
		s.vaults[v] = true
	}
}

// Unsubscribe removes a subscriber.
func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

// Publish sends a commit notice to every subscriber of the vault. A
// subscriber whose buffer is full misses it; only the newest seq matters
// because clients pull everything after their cursor.
func (h *Hub) Publish(vaultID string, seq int64) {
	h.send(Notice{VaultID: vaultID, Seq: seq})
}

// PublishEvent sends an event notice, with the vault's unchanged head, to
// every subscriber of the vault. Like Publish it may be missed; clients also
// poll.
func (h *Hub) PublishEvent(vaultID string, head int64, event string) {
	h.send(Notice{VaultID: vaultID, Seq: head, Event: event})
}

func (h *Hub) send(n Notice) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if !s.vaults[n.VaultID] {
			continue
		}
		select {
		case s.C <- n:
		default:
		}
	}
}
