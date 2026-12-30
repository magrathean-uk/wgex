// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/journal"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

var ErrLifecycleBusy = errors.New("lifecycle busy")
var ErrLifecycleStale = errors.New("lifecycle generation changed")
var ErrVerification = errors.New("lifecycle verification failed")

// LifecycleRecord is durable recovery intent. It deliberately excludes the
// engine configuration and other secret material. Attempted effects may have
// partly succeeded and must be reconciled even when their call returned error.
type LifecycleRecord struct {
	Fence             ports.Fence
	Resource          ports.Resource
	Engine            ports.TunnelInfo
	Routes            ports.RouteIntent
	Resolver          ports.ResolverIntent
	Filter            ports.FilterIntent
	Attempted         string
	BlockAttempted    bool
	RoutesAttempted   bool
	ResolverAttempted bool
	EngineUncertain   bool
	// resolverRemoved spares a retried teardown a second DNS removal: the
	// engine that proved ownership of the link may be gone by then. Not stored.
	resolverRemoved bool
}

// LifecycleJournal persists an intent before each effect. Save must be atomic
// and durable and must reject a generation that is no longer current.
type LifecycleJournal interface {
	Save(context.Context, LifecycleRecord) error
}

// JournalLifecycleStore stores the portable recovery record in the existing
// journal without altering the Swift fields. The caller reserves the generation
// in the journal before starting the transaction.
type JournalLifecycleStore struct{ Journal *journal.Journal }

func (j JournalLifecycleStore) Save(ctx context.Context, r LifecycleRecord) error {
	if j.Journal == nil {
		return errors.New("nil journal")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return j.Journal.Mutate(ctx, &r.Fence.Generation, func(d journal.Document) error { d["portableLifecycle"] = b; return nil })
}

// StartRequest contains generation-scoped intents. Resource identifies the
// filter and routes. Resolver ownership is derived from the engine identity and
// interface index. Empty tunnel-route interfaces are filled from the engine.
// Config is passed to the engine and is never included in the journal.
type StartRequest struct {
	Fence    ports.Fence
	Resource ports.Resource
	Config   ports.TunnelConfig
	Routes   ports.RouteIntent
	Resolver ports.ResolverIntent
	Filter   ports.FilterIntent
}
type LifecyclePorts struct {
	Engine   ports.Engine
	Routes   ports.Routes
	Resolver ports.Resolver
	Filter   ports.Filter
	Journal  LifecycleJournal
}

type Lifecycle struct {
	loop      *Loop
	ports     LifecyclePorts
	mu        sync.Mutex
	busy      bool
	cancel    context.CancelFunc
	done      chan struct{}
	active    *LifecycleRecord
	protected bool
	// stopping is set once a teardown of the active record began, also when it
	// then failed: measurements taken before no longer describe the tunnel.
	stopping bool
}

func NewLifecycle(loop *Loop, p LifecyclePorts) (*Lifecycle, error) {
	if loop == nil || p.Engine == nil || p.Routes == nil || p.Resolver == nil || p.Filter == nil || p.Journal == nil {
		return nil, errors.New("nil lifecycle dependency")
	}
	return &Lifecycle{loop: loop, ports: p}, nil
}

// Protected reports only a verified, current transaction, never a requested state.
func (c *Lifecycle) Protected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.protected && c.active != nil && c.active.Fence.Generation == c.loop.generation()
}

type lifecycleResult struct {
	record        LifecycleRecord
	err           error
	cleaned       bool
	cleanupFailed bool
}

func (c *Lifecycle) release() {
	c.mu.Lock()
	c.busy = false
	c.cancel()
	c.cancel = nil
	close(c.done)
	c.mu.Unlock()
}
func (c *Lifecycle) admit(ctx context.Context) (context.Context, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy || c.active != nil {
		return nil, ErrLifecycleBusy
	}
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	work, cancel := context.WithCancel(ctx)
	c.busy = true
	c.stopping = false
	c.cancel = cancel
	c.done = make(chan struct{})
	return work, nil
}

// Start runs all effects off the mutation lane. The loop fences completion;
// its abandoned callback compensates a late successful effect off-lane.
func (c *Lifecycle) Start(ctx context.Context, req StartRequest) error {
	if req.Fence.Owner == "" || req.Fence.ProfileID == "" || req.Fence.Generation == 0 || req.Resource.ID == "" || req.Resource.Identity == "" || req.Resource.Fence != req.Fence || req.Routes.Resource != req.Resource || req.Filter.Resource != req.Resource || !req.Filter.Block || req.Filter.TunnelInterface != "" {
		return errors.New("invalid lifecycle intent")
	}
	c.mu.Lock()
	active := c.active != nil
	c.mu.Unlock()
	if active {
		return ErrLifecycleBusy
	}
	work, err := c.admit(ctx)
	if err != nil {
		return err
	}
	reply := make(chan error, 1)
	entered := make(chan struct{})
	err = c.loop.Do(work, func(l *Lane) {
		close(entered)
		if l.Generation() != req.Fence.Generation {
			c.release()
			reply <- ErrLifecycleStale
			return
		}
		e := l.Effect(work, func(ctx context.Context) (any, error) { r := c.start(ctx, req); return r, nil }, func(_ *Lane, v any, _ error) {
			r := v.(lifecycleResult)
			c.mu.Lock()
			if r.err == nil || r.cleanupFailed {
				c.active = &r.record
				c.protected = r.err == nil
			}
			c.mu.Unlock()
			c.release()
			reply <- r.err
		}, func(v any, _ error) {
			go func() {
				r := v.(lifecycleResult)
				if !r.cleaned {
					cleanupErr := c.rollback(&r.record)
					r.err = errors.Join(r.err, cleanupErr)
					r.cleanupFailed = cleanupErr != nil
				}
				if r.err == nil {
					r.err = ErrLifecycleStale
				}
				if r.cleanupFailed {
					c.mu.Lock()
					c.active = &r.record
					c.protected = false
					c.mu.Unlock()
				}
				c.release()
				reply <- r.err
			}()
		})
		if e != nil {
			c.release()
			reply <- e
		}
	})
	if err != nil {
		select {
		case <-entered:
			return <-reply
		default:
			c.release()
			return err
		}
	}
	return <-reply
}

func (c *Lifecycle) save(ctx context.Context, r *LifecycleRecord, step string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.Attempted = step
	if err := c.ports.Journal.Save(ctx, *r); err != nil {
		return err
	}
	return ctx.Err()
}
func (c *Lifecycle) start(ctx context.Context, q StartRequest) lifecycleResult {
	r := LifecycleRecord{Fence: q.Fence, Resource: q.Resource, Routes: q.Routes, Resolver: q.Resolver, Filter: q.Filter}
	r.Routes.TunnelRoutes = slices.Clone(q.Routes.TunnelRoutes)
	// Any failed apply may have made changes, so rollback includes that step.
	fail := func(err error) lifecycleResult {
		cleanupErr := c.rollback(&r)
		return lifecycleResult{record: r, err: errors.Join(err, cleanupErr), cleaned: true, cleanupFailed: cleanupErr != nil}
	}
	if err := c.save(ctx, &r, "intent"); err != nil {
		return lifecycleResult{record: r, err: err, cleaned: true}
	}
	block := q.Filter
	block.TunnelInterface = ""
	r.BlockAttempted = true
	if err := c.save(ctx, &r, "block"); err != nil {
		return fail(err)
	}
	if err := c.ports.Filter.Apply(ctx, block); err != nil {
		return fail(err)
	}
	if observed, err := c.ports.Filter.Observe(ctx, block.Resource); err != nil || !sameFilter(observed, block) {
		return fail(errors.Join(ErrVerification, err))
	}
	if err := c.save(ctx, &r, "engine"); err != nil {
		return fail(err)
	}
	info, err := c.ports.Engine.Start(ctx, q.Fence, q.Config)
	r.Engine = info
	validEngine := info.Resource.Fence == q.Fence && info.Resource.ID != "" && info.Resource.Identity != ""
	if !validEngine {
		r.EngineUncertain = true
	}
	if err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if info.Resource.Fence != q.Fence || info.Resource.ID == "" || info.Resource.Identity == "" || info.Name == "" || info.Index == 0 || info.Index > 2147483647 {
		return fail(ErrVerification)
	}
	r.Resolver.Resource = ports.Resource{Fence: q.Fence, ID: strconv.FormatUint(info.Index, 10), Identity: info.Resource.Identity}
	for i := range r.Routes.TunnelRoutes {
		if r.Routes.TunnelRoutes[i].Interface == "" {
			r.Routes.TunnelRoutes[i].Interface = info.Name
		}
	}
	r.RoutesAttempted = true
	if err := c.save(ctx, &r, "routes"); err != nil {
		return fail(err)
	}
	if err := c.ports.Routes.Apply(ctx, r.Routes); err != nil {
		return fail(err)
	}
	r.ResolverAttempted = true
	if err := c.save(ctx, &r, "resolver"); err != nil {
		return fail(err)
	}
	if err := c.ports.Resolver.Apply(ctx, r.Resolver); err != nil {
		return fail(err)
	}
	r.Filter.TunnelInterface = info.Name
	if err := c.save(ctx, &r, "filter"); err != nil {
		return fail(err)
	}
	if err := c.ports.Filter.Apply(ctx, r.Filter); err != nil {
		return fail(err)
	}
	if err := c.save(ctx, &r, "verify"); err != nil {
		return fail(err)
	}
	if err := c.verify(ctx, r); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return lifecycleResult{record: r}
}
func (c *Lifecycle) verify(ctx context.Context, r LifecycleRecord) error {
	e, err := c.ports.Engine.Observe(ctx, r.Engine.Resource)
	if err != nil || e != r.Engine {
		return errors.Join(ErrVerification, err)
	}
	routes, err := c.ports.Routes.Observe(ctx, r.Resource)
	if err != nil || !reflect.DeepEqual(routes, r.Routes) {
		return errors.Join(ErrVerification, err)
	}
	dns, err := c.ports.Resolver.Observe(ctx, r.Resolver.Resource)
	if err != nil || !sameResolver(dns, r.Resolver) {
		return errors.Join(ErrVerification, err)
	}
	f, err := c.ports.Filter.Observe(ctx, r.Resource)
	if err != nil || !sameFilter(f, r.Filter) {
		return errors.Join(ErrVerification, err)
	}
	return nil
}

// sameResolver counts the root routing domain that DefaultRoute implies as present
// on both sides: the resolved adapter adds it and reads it back.
func sameResolver(a, b ports.ResolverIntent) bool {
	domains := func(r ports.ResolverIntent) []string {
		if r.DefaultRoute && !slices.Contains(r.Domains, "~.") {
			return append(slices.Clone(r.Domains), "~.")
		}
		return r.Domains
	}
	return a.Resource == b.Resource && a.DefaultRoute == b.DefaultRoute && slices.Equal(a.Servers, b.Servers) && slices.Equal(domains(a), domains(b))
}
func sameFilter(a, b ports.FilterIntent) bool {
	if a.Resource != b.Resource || a.Block != b.Block || a.TunnelInterface != b.TunnelInterface {
		return false
	}
	ae, be := slices.Clone(a.Endpoints), slices.Clone(b.Endpoints)
	ad, bd := slices.Clone(a.DNSServers), slices.Clone(b.DNSServers)
	slices.SortFunc(ae, func(x, y netip.AddrPort) int { return x.Compare(y) })
	slices.SortFunc(be, func(x, y netip.AddrPort) int { return x.Compare(y) })
	slices.SortFunc(ad, func(x, y netip.Addr) int { return x.Compare(y) })
	slices.SortFunc(bd, func(x, y netip.Addr) int { return x.Compare(y) })
	return slices.Equal(ae, be) && slices.Equal(ad, bd)
}

// rollback keeps or restores the block until all owned resources are removed.
// Each removal is attempted even if another fails; a failure retains the block.
// r notes what was removed, so the caller keeps it for a retry.
func (c *Lifecycle) rollback(r *LifecycleRecord) error {
	ctx := context.Background()
	block := r.Filter
	block.TunnelInterface = ""
	var errs []error
	if err := c.save(ctx, r, "rollback"); err != nil {
		errs = append(errs, err)
	}
	if r.BlockAttempted {
		if err := c.ports.Filter.Apply(ctx, block); err != nil {
			errs = append(errs, err)
		} else if got, err := c.ports.Filter.Observe(ctx, r.Resource); err != nil || !sameFilter(got, block) {
			errs = append(errs, errors.Join(ErrVerification, err))
		}
	}
	if r.ResolverAttempted && !r.resolverRemoved {
		if err := c.ports.Resolver.Remove(ctx, r.Resolver.Resource); err != nil {
			errs = append(errs, err)
		} else {
			r.resolverRemoved = true
		}
	}
	if r.RoutesAttempted {
		if err := c.ports.Routes.Remove(ctx, r.Resource); err != nil {
			errs = append(errs, err)
		}
	}
	if r.EngineUncertain {
		errs = append(errs, errors.New("engine ownership requires reconciliation"))
	}
	if r.Engine.Resource.Fence == r.Fence && r.Engine.Resource.ID != "" && r.Engine.Resource.Identity != "" {
		if err := c.ports.Engine.Stop(ctx, r.Engine.Resource); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := c.save(ctx, r, "removeFilter"); err != nil {
			errs = append(errs, err)
		} else if r.BlockAttempted {
			if err := c.ports.Filter.Remove(ctx, r.Resource); err != nil {
				errs = append(errs, err)
				if saveErr := c.save(ctx, r, "rollback"); saveErr != nil {
					errs = append(errs, saveErr)
				}
				if holdErr := c.ports.Filter.Apply(ctx, block); holdErr != nil {
					errs = append(errs, holdErr)
				} else if got, observeErr := c.ports.Filter.Observe(ctx, r.Resource); observeErr != nil || !sameFilter(got, block) {
					errs = append(errs, errors.Join(ErrVerification, observeErr))
				}
			}
		}
	}
	if len(errs) == 0 {
		if err := c.save(ctx, r, "stopped"); err != nil {
			errs = append(errs, err)
			// The failed write may still be on disk, where it would end recovery.
			if saveErr := c.save(ctx, r, "rollback"); saveErr != nil {
				errs = append(errs, saveErr)
			}
			if holdErr := c.ports.Filter.Apply(ctx, block); holdErr != nil {
				errs = append(errs, holdErr)
			} else if got, observeErr := c.ports.Filter.Observe(ctx, r.Resource); observeErr != nil || !sameFilter(got, block) {
				errs = append(errs, errors.Join(ErrVerification, observeErr))
			}
		}
	}
	return errors.Join(errs...)
}

// Stop cancels an in-flight start and waits for its compensation before it
// tears down an active generation. A failed teardown remains retryable.
func (c *Lifecycle) Stop(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	c.mu.Lock()
	if c.busy {
		c.cancel()
		done := c.done
		c.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		c.mu.Unlock()
	}
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		return ErrLifecycleBusy
	}
	if c.active == nil {
		c.mu.Unlock()
		return nil
	}
	// A caller that is already gone changes nothing: the pending maintenance retry
	// is dropped only by a teardown that really runs.
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	r := *c.active
	c.protected = false
	c.stopping = true
	c.busy = true
	// Teardown must finish even if the caller cancels, to avoid dropping the hold.
	c.cancel = func() {}
	c.done = make(chan struct{})
	c.mu.Unlock()
	defer c.release()
	err := c.rollback(&r)
	c.mu.Lock()
	if err == nil {
		c.active = nil
	} else {
		c.active = &r
	}
	c.mu.Unlock()
	if err != nil {
		return fmt.Errorf("teardown: %w", err)
	}
	return nil
}
