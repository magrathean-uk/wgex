// SPDX-License-Identifier: MIT
// Package controller provides the daemon's ordered mutation lane.
package controller

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

var ErrClosed = errors.New("controller loop closed")
var ErrGenerationExhausted = errors.New("controller generation exhausted")

// Loop serialises mutations and accepts effect results back on the same lane.
// Callbacks must be short and must not call Loop methods synchronously. Effects
// must honour their context and must not mutate lane-owned state themselves.
type Loop struct {
	requests chan request
	done     chan struct{}
	stop     chan struct{}
	once     sync.Once
	// current mirrors the lane's generation for readers that cannot call Do.
	current atomic.Uint64
}
type request struct {
	ctx   context.Context
	run   func(*Lane)
	reply chan error
}
type effectResult struct {
	id         uint64
	generation contract.Generation
	value      any
	err        error
}
type pending struct {
	cancel    context.CancelFunc
	ctx       context.Context
	complete  func(*Lane, any, error)
	abandoned func(any, error)
}

// Lane is valid only during a callback on its owning loop. Do not retain it.
type Lane struct {
	loop       *Loop
	generation contract.Generation
	next       uint64
	pending    map[uint64]pending
}

// NewLoop starts a lane at the recovered generation. Reconciliation and
// admission are the responsibility of its caller.
func NewLoop(generation contract.Generation) *Loop {
	l := &Loop{requests: make(chan request), done: make(chan struct{}), stop: make(chan struct{})}
	l.current.Store(uint64(generation))
	go l.run(generation)
	return l
}
func (l *Loop) run(generation contract.Generation) {
	lane := &Lane{loop: l, generation: generation, pending: make(map[uint64]pending)}
	defer close(l.done)
	defer func() {
		for _, p := range lane.pending {
			p.cancel()
		}
	}()
	for {
		select {
		case <-l.stop:
			return
		case r := <-l.requests:
			if r.ctx.Err() != nil {
				r.reply <- r.ctx.Err()
				continue
			}
			r.run(lane)
			r.reply <- nil
		}
	}
}

func (l *Loop) generation() contract.Generation { return contract.Generation(l.current.Load()) }

// Do runs fn in lane order. Once admitted, fn completes even if ctx is
// cancelled concurrently; cancellation before execution prevents the mutation.
func (l *Loop) Do(ctx context.Context, fn func(*Lane)) error {
	if ctx == nil || fn == nil {
		return errors.New("nil context or callback")
	}
	r := request{ctx: ctx, run: fn, reply: make(chan error, 1)}
	select {
	case <-l.stop:
		return ErrClosed
	case <-l.done:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case l.requests <- r:
	}
	// An admitted request is always answered before the lane stops. Waiting on
	// done as well could report ErrClosed for a mutation that ran.
	return <-r.reply
}

// Close stops admission and cancels all effects. It does not wait for adapters
// that ignore cancellation. Close is safe alongside Do and other Close calls.
func (l *Loop) Close() { l.once.Do(func() { close(l.stop) }); <-l.done }

func (s *Lane) Generation() contract.Generation { return s.generation }

// Advance invalidates and cancels every older effect before publishing the new
// generation. Generations never wrap, including after recovery.
func (s *Lane) Advance() (contract.Generation, error) {
	if uint64(s.generation) == math.MaxUint64 {
		return s.generation, ErrGenerationExhausted
	}
	for _, p := range s.pending {
		p.cancel()
	}
	s.generation++
	s.loop.current.Store(uint64(s.generation))
	return s.generation, nil
}

// Effect starts off-lane work. Exactly one callback receives its result:
// complete on the lane for a current result, or abandoned for a cancelled,
// stale or closed-loop result. abandoned may run on the lane or, after Close,
// on the effect goroutine; it must not access lane-owned state and must arrange
// compensation for any resource in the result. Neither callback may block the
// lane or synchronously call Loop methods.
func (s *Lane) Effect(ctx context.Context, work func(context.Context) (any, error), complete func(*Lane, any, error), abandoned func(any, error)) error {
	if ctx == nil || work == nil || complete == nil || abandoned == nil {
		return errors.New("nil effect argument")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.next == math.MaxUint64 {
		return errors.New("effect identifiers exhausted")
	}
	s.next++
	id, generation := s.next, s.generation
	effectCtx, cancel := context.WithCancel(ctx)
	s.pending[id] = pending{cancel: cancel, ctx: effectCtx, complete: complete, abandoned: abandoned}
	l := s.loop
	go func() {
		value, err := work(effectCtx)
		result := effectResult{id: id, generation: generation, value: value, err: err}
		r := request{ctx: context.Background(), run: func(lane *Lane) { lane.finish(result) }, reply: make(chan error, 1)}
		// Once received, run always replies before the lane can stop. Waiting for
		// that reply avoids racing shutdown against an already delivered result.
		select {
		case l.requests <- r:
			<-r.reply
		case <-l.done:
			abandoned(value, err)
		}
	}()
	return nil
}
func (s *Lane) finish(r effectResult) {
	p, ok := s.pending[r.id]
	if !ok {
		return
	}
	delete(s.pending, r.id)
	defer p.cancel()
	select {
	case <-s.loop.stop:
		p.abandoned(r.value, r.err)
		return
	default:
	}
	if r.generation != s.generation || p.ctx.Err() != nil {
		p.abandoned(r.value, r.err)
		return
	}
	p.complete(s, r.value, r.err)
}
