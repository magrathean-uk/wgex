// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

var ErrStatusClosed = errors.New("status coordinator closed")
var ErrStatusSequenceExhausted = errors.New("status sequence exhausted")

// StatusSample binds the status and its visibility to one snapshot. An empty
// owner denotes a global sample. Snapshot must read controller bookkeeping only,
// and must not call back into StatusCoordinator.
type StatusSample struct {
	Status contract.StatusMeasurement
	Owner  contract.OwnerID
}
type StatusSnapshot func() (StatusSample, error)

// StatusCoordinator serialises measurement, startup publication and delivery.
// Create one per daemon run, before starting the listener. The snapshot callback
// must capture its own state atomically and return no secret material.
type StatusCoordinator struct {
	mu          sync.Mutex
	snapshot    StatusSnapshot
	sequence    uint64
	ready       chan struct{}
	opened      bool
	closed      bool
	first       *StatusSample
	subscribers map[*StatusSubscription]struct{}
}

type StatusSubscription struct {
	coordinator *StatusCoordinator
	owner       contract.OwnerID
	includeLogs bool
	events      chan contract.Event
	closed      bool
}

func NewStatusCoordinator(snapshot StatusSnapshot) (*StatusCoordinator, error) {
	if snapshot == nil {
		return nil, errors.New("nil status snapshot")
	}
	return &StatusCoordinator{snapshot: snapshot, ready: make(chan struct{}), subscribers: make(map[*StatusSubscription]struct{})}, nil
}

func cloneSample(s StatusSample) StatusSample {
	if s.Status.ActiveProfileID != nil {
		id := *s.Status.ActiveProfileID
		s.Status.ActiveProfileID = &id
	}
	return s
}
func (c *StatusCoordinator) measure() (StatusSample, error) {
	if c.sequence == math.MaxUint64 {
		return StatusSample{}, ErrStatusSequenceExhausted
	}
	s, err := c.snapshot()
	if err != nil {
		return StatusSample{}, err
	}
	c.sequence++
	s.Status.Sequence = c.sequence
	return cloneSample(s), nil
}

// Open captures and delivers the first publication before releasing waiters.
// A failed capture leaves startup closed so the caller can retry. Calling Open
// again after success is harmless and never replaces the startup record.
func (c *StatusCoordinator) Open() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrStatusClosed
	}
	if c.opened {
		return nil
	}
	sample, err := c.measure()
	if err != nil {
		return err
	}
	body, err := json.Marshal(sample.Status)
	if err != nil {
		return err
	}
	c.first = &sample
	c.publish(sample.Owner, contract.Event{Kind: contract.EventStatus, Body: body})
	c.opened = true
	close(c.ready)
	return nil
}

// WaitAdmission implements the startup fence. Hello, subscriptions and the
// Swift plain-read exceptions pass immediately; other requests wait until the
// first observation or their caller-supplied deadline.
func (c *StatusCoordinator) WaitAdmission(ctx context.Context, operation contract.Operation) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrStatusClosed
	}
	switch operation {
	case contract.Hello, contract.SubscribeEvents, contract.SecureInstallStatus, contract.ProfileRevision:
		c.mu.Unlock()
		return nil
	}
	ready := c.ready
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ready:
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return ErrStatusClosed
		}
		return nil
	}
}

// Measure returns a fresh, owner-qualified sample after startup. A foreign
// owner receives a typed refusal. Sequence numbers are allocated only after a
// successful snapshot, including for a sample refused to a foreign owner.
func (c *StatusCoordinator) Measure(ctx context.Context, owner contract.OwnerID) (StatusSample, error) {
	if owner == "" {
		return StatusSample{}, contract.Failure{Code: contract.NotAuthorised}
	}
	if err := c.WaitAdmission(ctx, contract.Status); err != nil {
		return StatusSample{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return StatusSample{}, ErrStatusClosed
	}
	s, err := c.measure()
	if err != nil {
		return StatusSample{}, err
	}
	if s.Owner != "" && s.Owner != owner {
		return StatusSample{}, contract.Failure{Code: contract.NotAuthorised}
	}
	return s, nil
}

// Startup returns the immutable first sample only to its owner, or to everyone
// when it is global. It does not consume a sequence number.
func (c *StatusCoordinator) Startup(owner contract.OwnerID) (StatusSample, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if owner == "" || c.first == nil || (c.first.Owner != "" && c.first.Owner != owner) {
		return StatusSample{}, false
	}
	return cloneSample(*c.first), true
}

// PublishStatus is a heartbeat or state-change publication. Before startup or
// without subscribers it does not measure or consume a sequence number.
func (c *StatusCoordinator) PublishStatus() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrStatusClosed
	}
	if !c.opened || len(c.subscribers) == 0 {
		return nil
	}
	sample, err := c.measure()
	if err != nil {
		return err
	}
	body, err := json.Marshal(sample.Status)
	if err != nil {
		return err
	}
	c.publish(sample.Owner, contract.Event{Kind: contract.EventStatus, Body: body})
	return nil
}

// Subscribe admits an authenticated owner even while startup is fenced.
func (c *StatusCoordinator) Subscribe(owner contract.OwnerID, includeLogs bool) (*StatusSubscription, error) {
	if owner == "" {
		return nil, contract.Failure{Code: contract.NotAuthorised}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrStatusClosed
	}
	count := 0
	for s := range c.subscribers {
		if s.owner == owner {
			count++
		}
	}
	if count >= contract.MaxSubscriptionsPerOwner {
		return nil, contract.Failure{Code: contract.SubscriptionLimit}
	}
	s := &StatusSubscription{coordinator: c, owner: owner, includeLogs: includeLogs, events: make(chan contract.Event, contract.MaxQueuedEvents)}
	c.subscribers[s] = struct{}{}
	return s, nil
}
func (s *StatusSubscription) Events() <-chan contract.Event { return s.events }
func (s *StatusSubscription) closeLocked() {
	if !s.closed {
		s.closed = true
		delete(s.coordinator.subscribers, s)
		close(s.events)
	}
}
func (s *StatusSubscription) Close() {
	c := s.coordinator
	c.mu.Lock()
	defer c.mu.Unlock()
	s.closeLocked()
}

// Publish forwards an owner-scoped event in order. Empty owner is global.
// A slow consumer is disconnected and must reconnect and resynchronise.
func (c *StatusCoordinator) Publish(owner contract.OwnerID, event contract.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrStatusClosed
	}
	if !c.opened {
		return contract.Failure{Code: contract.Recovering}
	}
	c.publish(owner, event)
	return nil
}
func (c *StatusCoordinator) publish(owner contract.OwnerID, event contract.Event) {
	for s := range c.subscribers {
		if (owner != "" && s.owner != owner) || (event.Kind == contract.EventLog && !s.includeLogs) {
			continue
		}
		e := event
		e.Body = append([]byte(nil), event.Body...)
		select {
		case s.events <- e:
		default:
			s.closeLocked()
		}
	}
}

// Close wakes held requests and disconnects subscribers.
func (c *StatusCoordinator) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if !c.opened {
		close(c.ready)
	}
	for s := range c.subscribers {
		s.closeLocked()
	}
}
