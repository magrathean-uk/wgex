// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

var (
	ErrCaptiveDuration    = errors.New("invalid captive duration")
	ErrCaptiveUnavailable = errors.New("captive window unavailable")
	ErrCaptiveExtended    = errors.New("captive window already extended")
	ErrCaptiveExpired     = errors.New("captive window expired")
	// ErrCaptiveIncomplete means that opening or closing failed part way. Close
	// restores the tunnel; only then can a new window open.
	ErrCaptiveIncomplete = errors.New("captive window incomplete")
)

// CaptiveRecord is recovery intent. Continuous deadlines are valid only in the
// process that created them; a persisted window is always closed on restart.
type CaptiveRecord struct {
	Fence         ports.Fence
	ExpiresAtWall time.Time
	Deadline      time.Duration
	Extended      bool
}

// CaptiveClock must measure continuous elapsed time, including machine sleep.
// After must use the same clock. Native adapters must provide that guarantee.
type CaptiveClock interface {
	Continuous() time.Duration
	Wall() time.Time
	After(time.Duration) <-chan time.Time
}

// CaptiveEffects implement generation-fenced, durable and idempotent effects.
// Block and OpenException include readback verification. OpenException must
// enforce the record deadline independently, even if the daemon or an effect
// stalls; it must reject an already expired record. Save(nil) clears the
// recovery record. Restore reinstalls and verifies the owned routes, resolver,
// engine and connected policy, or restarts the intended tunnel under a block.
// Check verifies the current generation, secure installation and ownership.
type CaptiveEffects interface {
	Check(context.Context, ports.Fence) error
	Save(context.Context, ports.Fence, *CaptiveRecord) error
	Block(context.Context, ports.Fence) error
	RemoveDNS(context.Context, ports.Fence) error
	RemoveRoutes(context.Context, ports.Fence) error
	OpenException(context.Context, CaptiveRecord) error
	Restore(context.Context, ports.Fence) error
}

// Captive serialises operations and fences timers when replaced or closed.
// Its owner must call Reconcile before admitting mutations after a restart.
type Captive struct {
	mu          sync.Mutex
	clock       CaptiveClock
	effects     CaptiveEffects
	current     *CaptiveRecord
	timerCancel chan struct{}
}

func NewCaptive(clock CaptiveClock, effects CaptiveEffects) (*Captive, error) {
	if clock == nil || effects == nil {
		return nil, errors.New("nil captive dependency")
	}
	return &Captive{clock: clock, effects: effects}, nil
}

// Open validates duration and caller ownership before changing policy. Root is
// represented explicitly by isRoot, never inferred from an untrusted request.
func (c *Captive) Open(ctx context.Context, fence ports.Fence, caller string, isRoot bool, seconds, maximum int) error {
	if seconds < 1 || seconds > 3600 || maximum < 1 || maximum > 3600 || seconds > maximum {
		return ErrCaptiveDuration
	}
	if ctx == nil {
		return errors.New("nil context")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if fence.Owner == "" || fence.ProfileID == "" || fence.Generation == 0 || (!isRoot && caller != string(fence.Owner)) {
		return ErrCaptiveUnavailable
	}
	if c.current != nil && c.current.Fence != fence {
		return ErrCaptiveUnavailable
	}
	if c.current != nil {
		// The timer runs only while the window is open. After a failed step the
		// remaining record is for Close, never a window to extend.
		if c.timerCancel == nil {
			return ErrCaptiveIncomplete
		}
		if c.current.Extended {
			return ErrCaptiveExtended
		}
		if c.clock.Continuous() >= c.current.Deadline {
			return ErrCaptiveExpired
		}
	}
	if err := c.effects.Check(ctx, fence); err != nil {
		return err
	}
	now := c.clock.Continuous()
	next := CaptiveRecord{Fence: fence, Deadline: now + time.Duration(seconds)*time.Second, ExpiresAtWall: c.clock.Wall().Add(time.Duration(seconds) * time.Second)}
	if c.current != nil {
		next.Extended = true
		if c.current.Deadline > next.Deadline {
			next.Deadline = c.current.Deadline
		}
		if c.current.ExpiresAtWall.After(next.ExpiresAtWall) {
			next.ExpiresAtWall = c.current.ExpiresAtWall
		}
		if err := c.effects.Save(ctx, fence, &next); err != nil {
			return err
		}
		c.current = &next
		if err := c.effects.OpenException(ctx, next); err != nil {
			return c.failClosed(fence, err)
		}
		c.scheduleLocked(next)
		return nil
	}
	// Save before any effect, so interrupted transitions require reconciliation.
	if err := c.effects.Save(ctx, fence, &next); err != nil {
		return err
	}
	c.current = &next
	if err := c.effects.Block(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.RemoveDNS(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Check(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.RemoveRoutes(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Check(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if c.clock.Continuous() >= next.Deadline {
		return c.failClosed(fence, ErrCaptiveExpired)
	}
	if err := c.effects.OpenException(ctx, next); err != nil {
		return c.failClosed(fence, err)
	}
	c.scheduleLocked(next)
	return nil
}

// failClosed keeps recovery intent and attempts to reinstate the block even if
// the initiating context was cancelled or an effect partially succeeded.
func (c *Captive) failClosed(fence ports.Fence, cause error) error {
	c.cancelTimerLocked()
	return errors.Join(cause, c.effects.Block(context.Background(), fence))
}
func (c *Captive) cancelTimerLocked() {
	if c.timerCancel != nil {
		close(c.timerCancel)
		c.timerCancel = nil
	}
}
func (c *Captive) scheduleLocked(r CaptiveRecord) {
	c.cancelTimerLocked()
	cancel := make(chan struct{})
	c.timerCancel = cancel
	delay := r.Deadline - c.clock.Continuous()
	if delay < 0 {
		delay = 0
	}
	ch := c.clock.After(delay)
	go func() {
		select {
		case <-cancel:
			return
		case <-ch:
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.timerCancel != cancel || c.current == nil {
			return
		}
		// A clock adapter may deliver early; never withdraw before the deadline.
		if c.clock.Continuous() < c.current.Deadline {
			c.scheduleLocked(*c.current)
			return
		}
		_ = c.closeLocked(context.Background())
	}()
}

// Close blocks first, then restores the tunnel and clears durable intent only
// after successful verification. A failed close is retryable.
func (c *Captive) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked(ctx)
}
func (c *Captive) closeLocked(ctx context.Context) error {
	if c.current == nil {
		return nil
	}
	c.cancelTimerLocked()
	fence := c.current.Fence
	if err := c.effects.Block(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Check(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Restore(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Check(ctx, fence); err != nil {
		return c.failClosed(fence, err)
	}
	if err := c.effects.Save(ctx, fence, nil); err != nil {
		return c.failClosed(fence, err)
	}
	c.current = nil
	return nil
}

// Reconcile closes a persisted exception regardless of its old deadline.
func (c *Captive) Reconcile(ctx context.Context, record CaptiveRecord) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		return ErrCaptiveUnavailable
	}
	if record.Fence.Owner == "" || record.Fence.ProfileID == "" || record.Fence.Generation == 0 {
		return ErrCaptiveUnavailable
	}
	c.current = &record
	return c.closeLocked(ctx)
}
