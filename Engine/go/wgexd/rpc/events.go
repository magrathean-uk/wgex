// SPDX-License-Identifier: MIT
package rpc

import (
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

// Hub serialises delivery and enforces a queue limit per subscription. A full queue is disconnected: reconnect and resynchronise from status.
type Hub struct {
	mu     sync.Mutex
	owners map[contract.OwnerID]map[*Subscription]struct{}
}
type Subscription struct {
	hub    *Hub
	owner  contract.OwnerID
	events chan contract.Event
	closed bool
}

func (h *Hub) Subscribe(owner contract.OwnerID) (*Subscription, error) {
	if owner == "" {
		return nil, ErrDenied
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.owners == nil {
		h.owners = make(map[contract.OwnerID]map[*Subscription]struct{})
	}
	m := h.owners[owner]
	if len(m) >= contract.MaxSubscriptionsPerOwner {
		return nil, contract.Failure{Code: contract.SubscriptionLimit}
	}
	if m == nil {
		m = make(map[*Subscription]struct{})
		h.owners[owner] = m
	}
	s := &Subscription{hub: h, owner: owner, events: make(chan contract.Event, contract.MaxQueuedEvents)}
	m[s] = struct{}{}
	return s, nil
}
func (s *Subscription) Events() <-chan contract.Event { return s.events }
func (s *Subscription) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	delete(s.hub.owners[s.owner], s)
	if len(s.hub.owners[s.owner]) == 0 {
		delete(s.hub.owners, s.owner)
	}
	close(s.events)
}
func (s *Subscription) Close() { s.hub.mu.Lock(); defer s.hub.mu.Unlock(); s.closeLocked() }

// Publish is owner-filtered and preserves the order of calls admitted under the
// hub lock. It reports overflow and closes each slow subscription.
func (h *Hub) Publish(owner contract.OwnerID, event contract.Event) error {
	if owner == "" {
		return ErrDenied
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	overflow := false
	for s := range h.owners[owner] {
		e := event
		e.Body = append([]byte(nil), event.Body...)
		select {
		case s.events <- e:
		default:
			s.closeLocked()
			overflow = true
		}
	}
	if overflow {
		return ErrBackpressure
	}
	return nil
}
