// Package ws fans out "vault changed" notices to connected devices.
package ws

import "sync"

// Notice tells a device that a vault has a new change.
type Notice struct {
	VaultID string `json:"vaultId"`
	Seq     int64  `json:"seq"`
}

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

// Publish sends a notice to every subscriber of the vault. A subscriber whose
// buffer is full misses it; only the newest seq matters because clients pull
// everything after their cursor.
func (h *Hub) Publish(vaultID string, seq int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if !s.vaults[vaultID] {
			continue
		}
		select {
		case s.C <- Notice{VaultID: vaultID, Seq: seq}:
		default:
		}
	}
}
