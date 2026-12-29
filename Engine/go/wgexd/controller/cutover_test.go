// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type cutStore struct {
	mu   sync.Mutex
	r    *CutoverRecord
	fail bool
}

func (s *cutStore) Load(context.Context) (*CutoverRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.r == nil {
		return nil, nil
	}
	r := *s.r
	return &r, nil
}
func (s *cutStore) Save(_ context.Context, r CutoverRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("write")
	}
	s.r = &r
	return nil
}

type cutClock struct {
	mu    sync.Mutex
	now   time.Duration
	sleep chan time.Duration // when set, each sleep reports itself here and ends at once
}

func (c *cutClock) Now() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *cutClock) WallNow() time.Time { return time.Unix(1000, 0) }
func (c *cutClock) Sleep(ctx context.Context, d time.Duration) error {
	select {
	case c.sleep <- d:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *cutClock) advance(d time.Duration) { c.mu.Lock(); c.now += d; c.mu.Unlock() }

type cutEffects struct {
	mu            sync.Mutex
	starts, stops int
	fail          bool
}

func (e *cutEffects) Start(ctx context.Context, _ CutoverRecord) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.starts++
	return ctx.Err()
}
func (e *cutEffects) Stop(context.Context, CutoverRecord) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stops++
	if e.fail {
		return errors.New("stop")
	}
	return nil
}
func fixture(t *testing.T) (*Cutover, *cutStore, *cutClock, *cutEffects) {
	t.Helper()
	s := &cutStore{}
	cl := &cutClock{}
	e := &cutEffects{}
	c, err := NewCutover(context.Background(), s, cl, e, "launch")
	if err != nil {
		t.Fatal(err)
	}
	return c, s, cl, e
}
func arm(t *testing.T, c *Cutover, id string) {
	t.Helper()
	if err := c.Start(context.Background(), id, "profile", 42, 60*time.Second); err != nil {
		t.Fatal(err)
	}
}
func TestCutoverConfirmAndAbortFence(t *testing.T) {
	c, _, _, e := fixture(t)
	arm(t, c, "one")
	if !errors.Is(c.Confirm(context.Background(), 3), ErrCutoverOwner) {
		t.Fatal("owner")
	}
	if err := c.Confirm(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if err := c.Confirm(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(c.Abort(context.Background(), 42, "one"), ErrCutoverChanged) {
		t.Fatal("confirmed fence")
	}
	if err := c.Abort(context.Background(), 42, ""); err != nil {
		t.Fatal(err)
	}
	if e.stops != 1 || c.Snapshot().State != CutoverRolledBack {
		t.Fatal("rollback")
	}
}
func TestCutoverDeadlineAndStaleTimer(t *testing.T) {
	c, _, cl, e := fixture(t)
	arm(t, c, "one")
	cl.advance(60 * time.Second)
	if !errors.Is(c.Confirm(context.Background(), 42), ErrCutoverTimeout) {
		t.Fatal("deadline")
	}
	if e.stops != 1 {
		t.Fatal("stop")
	}
	arm(t, c, "two")
	if err := c.Expire(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	if c.Snapshot().ID != "two" || e.stops != 1 {
		t.Fatal("stale timer")
	}
	_ = c.Abort(context.Background(), 42, "")
}
func TestCutoverRecoveryAndRetry(t *testing.T) {
	c, s, cl, e := fixture(t)
	arm(t, c, "one")
	e.fail = true
	if err := c.Abort(context.Background(), 42, ""); err == nil {
		t.Fatal("expected failure")
	}
	if !c.Snapshot().RollbackPending {
		t.Fatal("pending")
	}
	e.fail = false
	c2, err := NewCutover(context.Background(), s, cl, e, "new")
	if err != nil {
		t.Fatal(err)
	}
	if err = c2.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c2.Snapshot().RollbackPending || c2.Snapshot().Reason != CutoverAborted {
		t.Fatal("retry")
	}
}
func TestCutoverDeadlineRollbackIsRetried(t *testing.T) {
	for _, step := range []string{"store", "stop"} {
		t.Run(step, func(t *testing.T) {
			c, s, cl, e := fixture(t)
			cl.sleep = make(chan time.Duration)
			set := func(fail bool) {
				if step == "store" {
					s.mu.Lock()
					s.fail = fail
					s.mu.Unlock()
				} else {
					e.mu.Lock()
					e.fail = fail
					e.mu.Unlock()
				}
			}
			arm(t, c, "one")
			set(true)
			cl.advance(60 * time.Second)
			if d := <-cl.sleep; d != 60*time.Second {
				t.Fatal(d)
			}
			// The deadline and one retry fail; each arms the next attempt.
			for range 2 {
				if d := <-cl.sleep; d != rollbackRetryDelay {
					t.Fatal(d)
				}
			}
			set(false)
			for deadline := time.Now().Add(5 * time.Second); c.Snapshot().RollbackPending || c.Snapshot().State != CutoverRolledBack; {
				select {
				case <-cl.sleep:
				case <-time.After(time.Millisecond):
				}
				if time.Now().After(deadline) {
					t.Fatal("the rollback was given up")
				}
			}
			if c.Snapshot().Reason != CutoverTimeoutReason {
				t.Fatal(c.Snapshot().Reason)
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.stops == 0 {
				t.Fatal("the trial tunnel was not stopped")
			}
		})
	}
}
func TestCutoverTimedOutRollbackFinishesAfterRestart(t *testing.T) {
	c, s, cl, e := fixture(t)
	arm(t, c, "one")
	cl.advance(60 * time.Second)
	e.fail = true
	if c.Expire(context.Background(), "one") == nil {
		t.Fatal("expected failure")
	}
	e.fail = false
	c2, err := NewCutover(context.Background(), s, cl, e, "new")
	if err != nil {
		t.Fatal(err)
	}
	if err = c2.Reconcile(context.Background()); err != nil || c2.Snapshot().RollbackPending || e.stops != 2 {
		t.Fatal(err, c2.Snapshot(), e.stops)
	}
}
func TestCutoverLeaseGuardAndWriteFailure(t *testing.T) {
	c, s, cl, e := fixture(t)
	release, err := c.Guard()
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(c.Start(context.Background(), "a", "p", 1, 60*time.Second), ErrCutoverRefused) {
		t.Fatal("guard")
	}
	release()
	release()
	if err = c.Quiesce(1); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(c.Start(context.Background(), "a", "p", 1, 60*time.Second), ErrCutoverRefused) {
		t.Fatal("lease")
	}
	cl.advance(time.Second)
	s.fail = true
	if c.Start(context.Background(), "a", "p", 1, 60*time.Second) == nil || e.starts != 0 {
		t.Fatal("write ahead")
	}
	s.fail = false
	arm(t, c, "a")
	s.fail = true
	if c.Abort(context.Background(), 42, "") == nil || e.stops != 0 || !c.Snapshot().RollbackPending {
		t.Fatal("rollback intent")
	}
	s.fail = false
	if err = c.Abort(context.Background(), 42, ""); err != nil {
		t.Fatal(err)
	}
}
func TestCutoverRestartArmed(t *testing.T) {
	c, s, cl, e := fixture(t)
	arm(t, c, "one")
	c2, err := NewCutover(context.Background(), s, cl, e, "new")
	if err != nil {
		t.Fatal(err)
	}
	if err = c2.Reconcile(context.Background()); err != nil || c2.Snapshot().Reason != CutoverRestart {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.timerCancel()
	c.mu.Unlock()
}

// slowStore advances the awake clock during its first save.
type slowStore struct {
	*cutStore
	clock *cutClock
	delay time.Duration
}

func (s *slowStore) Save(ctx context.Context, r CutoverRecord) error {
	s.clock.advance(s.delay)
	s.delay = 0
	return s.cutStore.Save(ctx, r)
}
func TestCutoverTimerUsesTheRecordedDeadline(t *testing.T) {
	for delay, want := range map[time.Duration]time.Duration{0: 60 * time.Second, 20 * time.Second: 40 * time.Second, 61 * time.Second: 0} {
		t.Run(delay.String(), func(t *testing.T) {
			c, s, cl, e := fixture(t)
			c.store = &slowStore{s, cl, delay}
			cl.sleep = make(chan time.Duration, 1)
			err := c.Start(context.Background(), "one", "profile", 42, 60*time.Second)
			if want == 0 {
				if !errors.Is(err, ErrCutoverTimeout) || e.starts != 0 || e.stops != 1 || c.Snapshot().State != CutoverRolledBack || len(cl.sleep) != 0 {
					t.Fatal(err, e.starts, e.stops, c.Snapshot())
				}
				arm(t, c, "two")
				if err := c.Expire(context.Background(), "one"); err != nil || e.stops != 1 || c.Snapshot().ID != "two" {
					t.Fatal("replacement touched", err)
				}
				_ = c.Abort(context.Background(), 42, "")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := <-cl.sleep; got != want {
				t.Fatal("waits", got)
			}
			_ = c.Abort(context.Background(), 42, "")
		})
	}
}
