// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	ErrCutoverRefused = errors.New("cutover refused")
	ErrCutoverOwner   = errors.New("cutover not authorised")
	ErrCutoverChanged = errors.New("cutover trial changed")
	ErrCutoverTimeout = errors.New("cutover timed out")
)

// rollbackRetryDelay separates the attempts of a rollback that failed.
const rollbackRetryDelay = 5 * time.Second

type CutoverState string

const (
	CutoverArmed      CutoverState = "armed"
	CutoverConfirmed  CutoverState = "confirmed"
	CutoverRolledBack CutoverState = "rolledBack"
)

type CutoverReason string

const (
	CutoverTimeoutReason CutoverReason = "timeout"
	CutoverAborted       CutoverReason = "aborted"
	CutoverRestart       CutoverReason = "daemonRestart"
	CutoverStartFailed   CutoverReason = "startFailed"
)

// CutoverRecord contains no configuration or secrets. AwakeDeadline is meaningful
// only in LaunchID's clock epoch. WallDeadline is advisory for display.
type CutoverRecord struct {
	ID, LaunchID, ProfileID string
	OwnerUID                uint32
	State                   CutoverState
	Reason                  CutoverReason
	WallDeadline            time.Time
	AwakeDeadline           time.Duration
	RollbackPending         bool
}

// CutoverStore must atomically and durably replace the record. Load returns nil
// when no trial exists. A failed Save must leave the previous record intact.
type CutoverStore interface {
	Load(context.Context) (*CutoverRecord, error)
	Save(context.Context, CutoverRecord) error
}

// CutoverClock measures awake time. Sleep must use the same suspending clock as
// Now and return promptly on cancellation; wall time is used only for display.
type CutoverClock interface {
	Now() time.Duration
	WallNow() time.Time
	Sleep(context.Context, time.Duration) error
}

// CutoverEffects implements the ordinary lifecycle and its complete rollback,
// including boot intent and trial secret removal. Stop must cancel an in-flight
// Start, wait for it to drain, and retain the blocking policy on failure.
type CutoverEffects interface {
	Start(context.Context, CutoverRecord) error
	Stop(context.Context, CutoverRecord) error
}
type Cutover struct {
	mu          sync.Mutex
	store       CutoverStore
	clock       CutoverClock
	effects     CutoverEffects
	launch      string
	trial       *CutoverRecord
	starting    bool
	active      bool
	rolling     chan struct{}
	timerCancel context.CancelFunc
	startCancel context.CancelFunc
	lease       time.Duration
	guards      int
}

func NewCutover(ctx context.Context, store CutoverStore, clock CutoverClock, effects CutoverEffects, launch string) (*Cutover, error) {
	if ctx == nil || store == nil || clock == nil || effects == nil || launch == "" {
		return nil, errors.New("invalid cutover dependencies")
	}
	r, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if r != nil {
		copy := *r
		r = &copy
	}
	return &Cutover{store: store, clock: clock, effects: effects, launch: launch, trial: r}, nil
}
func (c *Cutover) Snapshot() *CutoverRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trial == nil {
		return nil
	}
	r := *c.trial
	return &r
}
func (c *Cutover) save(ctx context.Context, r CutoverRecord) error {
	if err := c.store.Save(ctx, r); err != nil {
		return err
	}
	c.trial = &r
	return nil
}
func authorised(r *CutoverRecord, uid uint32) bool { return uid == 0 || uid == r.OwnerUID }

// Start assumes the caller has completed registry, secrets, generation and
// admission checks and reserved this command. IDs must be unique across trials.
func (c *Cutover) Start(ctx context.Context, id, profile string, owner uint32, window time.Duration) error {
	if ctx == nil || id == "" || profile == "" || window < 60*time.Second || window > 3600*time.Second || window%time.Second != 0 {
		return ErrCutoverRefused
	}
	c.mu.Lock()
	if c.starting || c.rolling != nil || c.guards != 0 || c.clock.Now() < c.lease || (c.trial != nil && (c.trial.State == CutoverArmed || c.trial.RollbackPending)) {
		c.mu.Unlock()
		return ErrCutoverRefused
	}
	r := CutoverRecord{ID: id, LaunchID: c.launch, ProfileID: profile, OwnerUID: owner, State: CutoverArmed, WallDeadline: c.clock.WallNow().Add(window), AwakeDeadline: c.clock.Now() + window}
	if err := c.save(ctx, r); err != nil {
		c.mu.Unlock()
		return err
	}
	// The save took awake time too: the trial ends at the recorded deadline.
	remaining := r.AwakeDeadline - c.clock.Now()
	if remaining <= 0 {
		c.mu.Unlock()
		return errors.Join(ErrCutoverTimeout, c.rollback(context.Background(), id, CutoverTimeoutReason))
	}
	c.starting = true
	startCtx, startCancel := context.WithCancel(ctx)
	c.startCancel = startCancel
	timerCtx, cancel := context.WithCancel(context.Background())
	c.timerCancel = cancel
	c.mu.Unlock()
	go func() {
		if c.clock.Sleep(timerCtx, remaining) == nil {
			_ = c.Expire(context.Background(), id)
		}
	}()
	err := c.effects.Start(startCtx, r)
	c.mu.Lock()
	c.starting = false
	startCancel()
	c.startCancel = nil
	still := c.trial != nil && c.trial.ID == id && c.trial.State == CutoverArmed && !c.trial.RollbackPending
	if err == nil && still {
		c.active = true
	}
	c.mu.Unlock()
	if err != nil && still {
		_ = c.rollback(context.Background(), id, CutoverStartFailed)
	}
	if err == nil && !still {
		return ErrCutoverChanged
	}
	return err
}
func (c *Cutover) Confirm(ctx context.Context, uid uint32) error {
	if ctx == nil {
		return ErrCutoverRefused
	}
	c.mu.Lock()
	r := c.trial
	if r == nil {
		c.mu.Unlock()
		return ErrCutoverRefused
	}
	if !authorised(r, uid) {
		c.mu.Unlock()
		return ErrCutoverOwner
	}
	if r.State == CutoverRolledBack && r.Reason == CutoverTimeoutReason {
		c.mu.Unlock()
		return ErrCutoverTimeout
	}
	if r.State == CutoverConfirmed && !r.RollbackPending {
		c.mu.Unlock()
		return nil
	}
	if r.State != CutoverArmed || r.RollbackPending || c.starting || !c.active || c.rolling != nil {
		c.mu.Unlock()
		return ErrCutoverRefused
	}
	if c.clock.Now() >= r.AwakeDeadline {
		id := r.ID
		c.mu.Unlock()
		if err := c.rollback(context.Background(), id, CutoverTimeoutReason); err != nil {
			return err
		}
		return ErrCutoverTimeout
	}
	next := *r
	next.State = CutoverConfirmed
	next.AwakeDeadline = 0
	err := c.save(ctx, next)
	if err == nil && c.timerCancel != nil {
		c.timerCancel()
		c.timerCancel = nil
	}
	c.mu.Unlock()
	return err
}

// Abort with onlyTrial set is a compare-and-abort fence for an armed trial.
func (c *Cutover) Abort(ctx context.Context, uid uint32, onlyTrial string) error {
	if ctx == nil {
		return ErrCutoverRefused
	}
	c.mu.Lock()
	r := c.trial
	if r == nil {
		c.mu.Unlock()
		if onlyTrial != "" {
			return ErrCutoverChanged
		}
		return nil
	}
	if !authorised(r, uid) {
		c.mu.Unlock()
		return ErrCutoverOwner
	}
	if onlyTrial != "" && (r.ID != onlyTrial || r.State != CutoverArmed || r.RollbackPending) {
		c.mu.Unlock()
		return ErrCutoverChanged
	}
	if r.State == CutoverRolledBack && !r.RollbackPending {
		c.mu.Unlock()
		return nil
	}
	id := r.ID
	c.mu.Unlock()
	return c.rollbackFenced(ctx, id, CutoverAborted, onlyTrial != "")
}
func (c *Cutover) Expire(ctx context.Context, id string) error {
	c.mu.Lock()
	r := c.trial
	if r == nil || r.ID != id || r.State != CutoverArmed || r.RollbackPending || c.clock.Now() < r.AwakeDeadline {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	return c.rollback(ctx, id, CutoverTimeoutReason)
}

// Reconcile must run before accepting commands on daemon startup.
func (c *Cutover) Reconcile(ctx context.Context) error {
	c.mu.Lock()
	r := c.trial
	if r == nil || (!r.RollbackPending && (r.State != CutoverArmed || r.LaunchID == c.launch)) {
		c.mu.Unlock()
		return nil
	}
	id, reason := r.ID, CutoverRestart
	if r.RollbackPending && r.Reason != "" {
		reason = r.Reason
	}
	c.mu.Unlock()
	return c.rollback(ctx, id, reason)
}
func (c *Cutover) rollback(ctx context.Context, id string, reason CutoverReason) error {
	return c.rollbackFenced(ctx, id, reason, false)
}
func (c *Cutover) rollbackFenced(ctx context.Context, id string, reason CutoverReason, armedOnly bool) error {
	c.mu.Lock()
	r := c.trial
	if r == nil || r.ID != id || (armedOnly && (r.State != CutoverArmed || r.RollbackPending)) {
		c.mu.Unlock()
		if armedOnly {
			return ErrCutoverChanged
		}
		return nil
	}
	if reason == CutoverTimeoutReason && !r.RollbackPending && (r.State != CutoverArmed || c.clock.Now() < r.AwakeDeadline) {
		c.mu.Unlock()
		return nil
	}
	if c.rolling != nil {
		done := c.rolling
		c.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.trial != nil && c.trial.ID == id && c.trial.RollbackPending {
			return ErrCutoverRefused
		}
		return nil
	}
	if r.State == CutoverRolledBack && !r.RollbackPending {
		c.mu.Unlock()
		return nil
	}
	done := make(chan struct{})
	c.rolling = done
	c.active = false
	if c.startCancel != nil {
		c.startCancel()
	}
	if c.timerCancel != nil {
		c.timerCancel()
		c.timerCancel = nil
	}
	next := *r
	next.State = CutoverRolledBack
	next.Reason = reason
	next.RollbackPending = true
	next.AwakeDeadline = 0
	// Keep an in-memory fence even if the write fails; never tear down until the
	// durable rollback intent succeeds, so restart cannot restore deleted secrets.
	err := c.save(context.Background(), next)
	if err != nil {
		c.trial = &next
		c.rolling = nil
		c.retryRollbackLocked()
		close(done)
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()
	err = c.effects.Stop(context.Background(), next)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		next.RollbackPending = false
		err = c.save(context.Background(), next)
	}
	c.rolling = nil
	if err != nil {
		c.retryRollbackLocked()
	}
	close(done)
	return err
}

// retryRollbackLocked arms the next attempt of a rollback that failed. The trial
// exists for a person the new tunnel may have cut off, who cannot send it again.
func (c *Cutover) retryRollbackLocked() {
	ctx, cancel := context.WithCancel(context.Background())
	c.timerCancel = cancel
	go func() {
		if c.clock.Sleep(ctx, rollbackRetryDelay) == nil {
			_ = c.Reconcile(context.Background())
		}
	}()
}

// Quiesce grants a process-local unregister lease. Guarded requests hold an
// arming fence until their returned release is called.
func (c *Cutover) Quiesce(seconds int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if seconds < 1 || seconds > 60 {
		return ErrCutoverRefused
	}
	if c.trial != nil && c.trial.State == CutoverArmed {
		return ErrCutoverRefused
	}
	c.lease = c.clock.Now() + time.Duration(seconds)*time.Second
	return nil
}
func (c *Cutover) Guard() (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trial != nil && c.trial.State == CutoverArmed {
		return nil, ErrCutoverRefused
	}
	c.guards++
	var once sync.Once
	return func() { once.Do(func() { c.mu.Lock(); c.guards--; c.mu.Unlock() }) }, nil
}
