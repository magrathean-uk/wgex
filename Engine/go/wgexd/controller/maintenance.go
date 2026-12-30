// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// UnderlayRebinder completes only after the socket rebind has succeeded or
// failed. An adapter for an asynchronous engine must await its completion event.
type UnderlayRebinder interface {
	Rebind(context.Context, ports.Resource, uint32, uint32) error
}

type MaintenanceRequest struct {
	Fence                    ports.Fence
	Satisfied                bool
	InterfaceV4, InterfaceV6 uint32
	Routes                   ports.RouteIntent
	Resolver                 ports.ResolverIntent
	Filter                   ports.FilterIntent
}

type MaintenanceProtection string

const (
	MaintenanceUnknown   MaintenanceProtection = "unknown"
	MaintenanceBlocked   MaintenanceProtection = "blocked"
	MaintenanceProtected MaintenanceProtection = "protected"
)

var ErrUnderlayUnavailable = errors.New("underlay unavailable")

// Maintenance owns retry scheduling; callers supply monotonic time and drive
// Retry when due. The lifecycle slot serialises it with start and stop.
type Maintenance struct {
	lifecycle  *Lifecycle
	rebind     UnderlayRebinder
	mu         sync.Mutex  // may be held while taking lifecycle.mu, never the reverse
	fence      ports.Fence // the tunnel that protection and pending belong to
	pending    *MaintenanceRequest
	due        time.Time
	attempt    int
	protection MaintenanceProtection
}

func NewMaintenance(c *Lifecycle, r UnderlayRebinder) (*Maintenance, error) {
	if c == nil || r == nil {
		return nil, errors.New("nil maintenance dependency")
	}
	return &Maintenance{lifecycle: c, rebind: r, protection: MaintenanceUnknown}, nil
}
func (m *Maintenance) Status() (MaintenanceProtection, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked()
	return m.protection, m.due
}

// expireLocked drops the verdict and the pending request once their tunnel was
// stopped or replaced, or the lane moved past its generation: neither says anything about the state after that.
func (m *Maintenance) expireLocked() {
	c := m.lifecycle
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil && c.active.Fence == m.fence && !c.stopping && m.fence.Generation == c.loop.generation() {
		return
	}
	m.protection = MaintenanceUnknown
	m.pending = nil
	m.due = time.Time{}
	m.attempt = 0
}
func cloneMaintenance(q MaintenanceRequest) MaintenanceRequest {
	q.Routes.EndpointPins = slices.Clone(q.Routes.EndpointPins)
	q.Routes.TunnelRoutes = slices.Clone(q.Routes.TunnelRoutes)
	q.Resolver.Servers = slices.Clone(q.Resolver.Servers)
	q.Resolver.Domains = slices.Clone(q.Resolver.Domains)
	q.Filter.Endpoints = slices.Clone(q.Filter.Endpoints)
	q.Filter.DNSServers = slices.Clone(q.Filter.DNSServers)
	return q
}
func (m *Maintenance) Retry(ctx context.Context, now time.Time) (bool, error) {
	m.mu.Lock()
	m.expireLocked()
	if m.pending == nil || now.Before(m.due) {
		m.mu.Unlock()
		return false, nil
	}
	q := cloneMaintenance(*m.pending)
	m.mu.Unlock()
	return true, m.Rebind(ctx, q, now)
}

// Rebind holds and reads back the blocking filter before changing the path.
// The desired record is durable before each effect; a failed readback is never
// treated as proof of protection. No removal occurs on failure.
func (m *Maintenance) Rebind(ctx context.Context, q MaintenanceRequest, now time.Time) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	q = cloneMaintenance(q)
	c := m.lifecycle
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		return ErrLifecycleBusy
	}
	if c.active == nil || c.active.Fence != q.Fence {
		c.mu.Unlock()
		return ErrLifecycleStale
	}
	r := *c.active
	if q.Routes.Resource != r.Resource || q.Filter.Resource != r.Resource || q.Resolver.Resource != r.Resolver.Resource || !q.Filter.Block || q.Filter.TunnelInterface != r.Engine.Name {
		c.mu.Unlock()
		return errors.New("invalid maintenance intent")
	}
	work, cancel := context.WithCancel(ctx)
	c.busy = true
	c.cancel = cancel
	c.done = make(chan struct{})
	c.protected = false
	c.stopping = false // this rebind measures the tunnel again
	c.mu.Unlock()
	m.mu.Lock()
	m.protection = MaintenanceUnknown
	m.mu.Unlock()
	reply := make(chan error, 1)
	entered := make(chan struct{})
	err := c.loop.Do(work, func(l *Lane) {
		close(entered)
		if l.Generation() != q.Fence.Generation {
			c.release()
			reply <- ErrLifecycleStale
			return
		}
		err := l.Effect(work, func(ctx context.Context) (any, error) { return m.run(ctx, r, q), nil }, func(_ *Lane, v any, _ error) {
			result := v.(maintenanceResult)
			c.mu.Lock()
			if result.err == nil {
				c.active = &result.record
				c.protected = true
			} else {
				c.active = &result.record
			}
			c.mu.Unlock()
			m.finish(q, now, result)
			c.release()
			reply <- result.err
		}, func(v any, _ error) {
			go func() {
				result := v.(maintenanceResult)
				result.err = errors.Join(result.err, ErrLifecycleStale)
				if result.protection == MaintenanceProtected {
					hold := result.record.Filter
					hold.TunnelInterface = ""
					holdErr := c.ports.Filter.Apply(context.Background(), hold)
					if holdErr == nil {
						got, e := c.ports.Filter.Observe(context.Background(), hold.Resource)
						if e != nil || !sameFilter(got, hold) {
							holdErr = errors.Join(ErrVerification, e)
						}
					}
					result.err = errors.Join(result.err, holdErr)
				}
				// The effect already attempted to hold the block. Never publish a stale
				// measurement or schedule a retry for a superseded generation.
				c.mu.Lock()
				c.active = &result.record
				c.protected = false
				c.mu.Unlock()
				m.mu.Lock()
				m.protection = MaintenanceUnknown
				m.pending = nil
				m.due = time.Time{}
				m.mu.Unlock()
				c.release()
				reply <- result.err
			}()
		})
		if err != nil {
			c.release()
			reply <- err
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

type maintenanceResult struct {
	record     LifecycleRecord
	protection MaintenanceProtection
	err        error
}

func (m *Maintenance) finish(q MaintenanceRequest, now time.Time, r maintenanceResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fence = q.Fence
	m.protection = r.protection
	if r.err == nil {
		m.pending = nil
		m.due = time.Time{}
		m.attempt = 0
		return
	}
	delays := [...]time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}
	i := min(m.attempt, 2)
	if m.attempt < 3 {
		m.attempt++
	}
	m.due = now.Add(delays[i])
	m.pending = &q
}
func (m *Maintenance) run(ctx context.Context, r LifecycleRecord, q MaintenanceRequest) maintenanceResult {
	c := m.lifecycle
	// Record the union of endpoint allowances until the new routes are installed.
	block := r.Filter
	block.TunnelInterface = ""
	block.Endpoints = append(slices.Clone(r.Filter.Endpoints), q.Filter.Endpoints...)
	block.DNSServers = append(slices.Clone(r.Filter.DNSServers), q.Filter.DNSServers...)
	block.Endpoints = uniqueEndpoints(block.Endpoints)
	block.DNSServers = uniqueAddresses(block.DNSServers)
	result := maintenanceResult{record: r, protection: MaintenanceUnknown}
	fail := func(err error) maintenanceResult {
		result.err = err
		// Reassert a restrictive policy even after cancellation or a partial apply.
		hold := block
		hold.TunnelInterface = ""
		holdCtx := context.Background()
		if e := c.ports.Filter.Apply(holdCtx, hold); e != nil {
			result.err = errors.Join(err, e)
			return result
		}
		got, e := c.ports.Filter.Observe(holdCtx, hold.Resource)
		if e != nil || !sameFilter(got, hold) {
			result.err = errors.Join(err, ErrVerification, e)
			return result
		}
		result.protection = MaintenanceBlocked
		return result
	}
	if err := c.save(ctx, &result.record, "maintenance-block"); err != nil {
		return fail(err)
	}
	if err := c.ports.Filter.Apply(ctx, block); err != nil {
		return fail(err)
	}
	if got, err := c.ports.Filter.Observe(ctx, block.Resource); err != nil || !sameFilter(got, block) {
		return fail(errors.Join(ErrVerification, err))
	}
	if !q.Satisfied {
		return fail(ErrUnderlayUnavailable)
	}
	if err := c.save(ctx, &result.record, "maintenance-rebind"); err != nil {
		return fail(err)
	}
	if err := m.rebind.Rebind(ctx, r.Engine.Resource, q.InterfaceV4, q.InterfaceV6); err != nil {
		return fail(err)
	}
	result.record.Routes = q.Routes
	result.record.Resolver = q.Resolver
	result.record.Filter = q.Filter
	if err := c.save(ctx, &result.record, "maintenance-routes"); err != nil {
		return fail(err)
	}
	if err := c.ports.Routes.Apply(ctx, q.Routes); err != nil {
		return fail(err)
	}
	result.record.resolverRemoved = false
	if err := c.save(ctx, &result.record, "maintenance-resolver"); err != nil {
		return fail(err)
	}
	if err := c.ports.Resolver.Apply(ctx, q.Resolver); err != nil {
		return fail(err)
	}
	if err := c.save(ctx, &result.record, "maintenance-filter"); err != nil {
		return fail(err)
	}
	if err := c.ports.Filter.Apply(ctx, q.Filter); err != nil {
		return fail(err)
	}
	if err := c.save(ctx, &result.record, "maintenance-verify"); err != nil {
		return fail(err)
	}
	if err := c.verify(ctx, result.record); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	result.protection = MaintenanceProtected
	return result
}
func uniqueEndpoints(v []netip.AddrPort) []netip.AddrPort {
	slices.SortFunc(v, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return slices.Compact(v)
}
func uniqueAddresses(v []netip.Addr) []netip.Addr {
	slices.SortFunc(v, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(v)
}
