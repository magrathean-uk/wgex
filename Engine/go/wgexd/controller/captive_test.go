// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type captiveClock struct {
	mu     sync.Mutex
	now    time.Duration
	wall   time.Time
	timers []chan time.Time
}

func (c *captiveClock) Continuous() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *captiveClock) Wall() time.Time           { c.mu.Lock(); defer c.mu.Unlock(); return c.wall }
func (c *captiveClock) After(time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.timers = append(c.timers, ch)
	return ch
}
func (c *captiveClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now += d
	c.wall = c.wall.Add(d)
	timers := c.timers
	c.timers = nil
	c.mu.Unlock()
	for _, ch := range timers {
		ch <- time.Time{}
	}
}

type captiveEffects struct {
	calls  []string
	fail   string
	record *CaptiveRecord
	done   chan struct{}
}

func (e *captiveEffects) call(s string) error {
	e.calls = append(e.calls, s)
	if e.fail == s {
		return errors.New(s)
	}
	return nil
}
func (e *captiveEffects) Check(context.Context, ports.Fence) error { return e.call("check") }
func (e *captiveEffects) Save(_ context.Context, _ ports.Fence, r *CaptiveRecord) error {
	if err := e.call("save"); err != nil {
		return err
	}
	if r == nil {
		e.record = nil
		if e.done != nil {
			close(e.done)
			e.done = nil
		}
	} else {
		copy := *r
		e.record = &copy
	}
	return nil
}
func (e *captiveEffects) Block(context.Context, ports.Fence) error        { return e.call("block") }
func (e *captiveEffects) RemoveDNS(context.Context, ports.Fence) error    { return e.call("dns") }
func (e *captiveEffects) RemoveRoutes(context.Context, ports.Fence) error { return e.call("routes") }
func (e *captiveEffects) OpenException(context.Context, CaptiveRecord) error {
	return e.call("exception")
}
func (e *captiveEffects) Restore(context.Context, ports.Fence) error { return e.call("restore") }
func captiveFixture(t *testing.T) (*Captive, *captiveClock, *captiveEffects, ports.Fence) {
	t.Helper()
	clock := &captiveClock{wall: time.Unix(1000, 0)}
	e := &captiveEffects{}
	c, err := NewCaptive(clock, e)
	if err != nil {
		t.Fatal(err)
	}
	return c, clock, e, ports.Fence{Owner: "owner", ProfileID: "profile", Generation: 1}
}
func TestCaptiveOpenExtendClose(t *testing.T) {
	c, clock, e, f := captiveFixture(t)
	ctx := context.Background()
	if err := c.Open(ctx, f, "owner", false, 10, 30); err != nil {
		t.Fatal(err)
	}
	want := []string{"check", "save", "block", "dns", "check", "routes", "check", "exception"}
	if !reflect.DeepEqual(e.calls, want) {
		t.Fatalf("calls %v", e.calls)
	}
	clock.advance(2 * time.Second)
	if err := c.Open(ctx, f, "owner", false, 3, 30); err != nil {
		t.Fatal(err)
	}
	if !e.record.Extended || e.record.Deadline != 10*time.Second {
		t.Fatalf("record %+v", e.record)
	}
	if err := c.Open(ctx, f, "owner", false, 5, 30); !errors.Is(err, ErrCaptiveExtended) {
		t.Fatal(err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if e.record != nil {
		t.Fatal("record retained")
	}
}
func TestCaptiveAdmissionAndExpiry(t *testing.T) {
	c, clock, e, f := captiveFixture(t)
	ctx := context.Background()
	for _, sec := range []int{0, 31, 3601} {
		if !errors.Is(c.Open(ctx, f, "owner", false, sec, 30), ErrCaptiveDuration) {
			t.Fatal(sec)
		}
	}
	if !errors.Is(c.Open(ctx, f, "other", false, 1, 30), ErrCaptiveUnavailable) || len(e.calls) != 0 {
		t.Fatal(e.calls)
	}
	if err := c.Open(ctx, f, "", true, 1, 30); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	e.done = done
	clock.advance(time.Second)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timer did not close")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		t.Fatal("window still open")
	}
}
func TestCaptiveFailureAndReconcile(t *testing.T) {
	for _, step := range []string{"block", "dns", "routes", "exception"} {
		t.Run(step, func(t *testing.T) {
			c, _, e, f := captiveFixture(t)
			e.fail = step
			if c.Open(context.Background(), f, "owner", false, 10, 30) == nil {
				t.Fatal("expected failure")
			}
			if e.record == nil || e.calls[len(e.calls)-1] != "block" {
				t.Fatal(e.calls)
			}
			e.fail = ""
			// A retry must not pass for an extension that skips the failed steps.
			e.calls = nil
			if err := c.Open(context.Background(), f, "owner", false, 10, 30); !errors.Is(err, ErrCaptiveIncomplete) || len(e.calls) != 0 {
				t.Fatal(err, e.calls)
			}
			if err := c.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := c.Open(context.Background(), f, "owner", false, 10, 30); err != nil || !containsOrder(e.calls, []string{"block", "dns", "routes", "exception"}) {
				t.Fatal(err, e.calls)
			}
			if err := c.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
	c, _, e, f := captiveFixture(t)
	r := CaptiveRecord{Fence: f, Deadline: time.Hour}
	if err := c.Reconcile(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(e.calls, []string{"block", "check", "restore", "check", "save"}) {
		t.Fatal(e.calls)
	}
}

func TestCaptiveExpiryAndFailedCloseRemainRecoverable(t *testing.T) {
	c, clock, e, f := captiveFixture(t)
	ctx := context.Background()
	if err := c.Open(ctx, f, "owner", false, 10, 30); err != nil {
		t.Fatal(err)
	}
	clock.mu.Lock()
	clock.now = 10 * time.Second
	clock.mu.Unlock()
	if err := c.Open(ctx, f, "owner", false, 10, 30); !errors.Is(err, ErrCaptiveExpired) {
		t.Fatal(err)
	}
	e.fail = "restore"
	if err := c.Close(ctx); err == nil || e.record == nil || e.calls[len(e.calls)-1] != "block" {
		t.Fatalf("failed close: %v %v", err, e.calls)
	}
	e.fail = ""
	if err := c.Close(ctx); err != nil || e.record != nil {
		t.Fatalf("retry: %v", err)
	}
}

func TestCaptiveExtensionUsesLaterDeadline(t *testing.T) {
	c, clock, e, f := captiveFixture(t)
	ctx := context.Background()
	if err := c.Open(ctx, f, "owner", false, 10, 30); err != nil {
		t.Fatal(err)
	}
	clock.mu.Lock()
	clock.now = 4 * time.Second
	clock.wall = clock.wall.Add(4 * time.Second)
	clock.mu.Unlock()
	if err := c.Open(ctx, f, "owner", false, 20, 30); err != nil {
		t.Fatal(err)
	}
	if e.record.Deadline != 24*time.Second || !e.record.ExpiresAtWall.Equal(time.Unix(1024, 0)) {
		t.Fatalf("record %+v", e.record)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
