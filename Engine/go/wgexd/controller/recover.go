// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/journal"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// ErrResourceAbsent is returned by an observer only when it has established
// that the named owned resource is absent. Other observation errors are unknown.
var ErrResourceAbsent = errors.New("owned resource absent")
var ErrRecoveryOwnership = errors.New("recovery ownership unproved")

// Recover reconciles a journal snapshot before the service admits requests or
// creates a tunnel. The caller must keep that admission fence closed until it
// returns nil, including across retries. Native/Swift journal resources and
// intent require their own reconciliation; this handles portableLifecycle only.
// It never marks the previous tunnel protected or attempts a secret-dependent
// restart. A stopped record is an idempotent completed teardown.
func (c *Lifecycle) Recover(ctx context.Context, snapshot journal.Checkpoint) error {
	work, err := c.admit(ctx)
	if err != nil {
		return err
	}
	defer c.release()
	var generation contract.Generation
	if err := json.Unmarshal(snapshot.Document["generation"], &generation); err != nil {
		return fmt.Errorf("recovery generation: %w", journal.ErrInvalid)
	}
	if err := c.recoveryFence(work, generation); err != nil {
		return err
	}
	raw, ok := snapshot.Document["portableLifecycle"]
	if !ok {
		return nil
	}
	var r LifecycleRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("recovery record: %w", journal.ErrInvalid)
	}
	// A start reserves its generation before it writes its record, so the finished
	// teardown of an earlier generation is as complete as one of the current.
	if r.Attempted == "stopped" && r.Fence.Generation != 0 && r.Fence.Generation <= generation {
		return nil
	}
	if err := validateRecovery(r, generation); err != nil {
		return err
	}
	// Remember the last attempted effect before the teardown mark replaces it.
	engineWasStarting := r.Attempted == "engine" && r.Engine.Resource.ID == ""
	if engineWasStarting {
		r.EngineUncertain = true
	}
	// A durable teardown mark precedes every destructive effect.
	if err := c.save(work, &r, "rollback"); err != nil {
		return err
	}
	if r.BlockAttempted {
		block := r.Filter
		block.TunnelInterface = ""
		if err := c.ports.Filter.Apply(work, block); err != nil {
			return err
		}
		got, err := c.ports.Filter.Observe(work, r.Resource)
		if err != nil || !sameFilter(got, block) {
			return errors.Join(ErrVerification, err)
		}
	}
	// Observe before removing: matching generation, identifier and identity are
	// the ownership proof. Unknown or mismatched observations keep the hold.
	var resolver, routes, engine bool
	if r.ResolverAttempted {
		got, e := c.ports.Resolver.Observe(work, r.Resolver.Resource)
		if errors.Is(e, contract.Failure{Code: contract.ProtectionUnknown}) && got.Resource == r.Resolver.Resource {
			// Ours, but half applied or changed by another program. It is about to be removed, so its state does not matter.
			e = nil
		}
		if e == nil {
			if got.Resource != r.Resolver.Resource {
				return ErrRecoveryOwnership
			}
			resolver = true
		} else if !errors.Is(e, ErrResourceAbsent) {
			return errors.Join(ErrRecoveryOwnership, e)
		}
	}
	if r.RoutesAttempted {
		got, e := c.ports.Routes.Observe(work, r.Resource)
		if e == nil {
			if got.Resource != r.Resource {
				return ErrRecoveryOwnership
			}
			routes = true
		} else if !errors.Is(e, ErrResourceAbsent) {
			return errors.Join(ErrRecoveryOwnership, e)
		}
	}
	if r.EngineUncertain || (engineWasStarting && r.Engine.Resource.ID == "") {
		return ErrRecoveryOwnership
	}
	if r.Engine.Resource.ID != "" {
		got, e := c.ports.Engine.Observe(work, r.Engine.Resource)
		if e == nil {
			if got != r.Engine {
				return ErrRecoveryOwnership
			}
			engine = true
		} else if !errors.Is(e, ErrResourceAbsent) {
			return errors.Join(ErrRecoveryOwnership, e)
		}
	}
	for _, remove := range []func() error{
		func() error {
			if resolver {
				return c.ports.Resolver.Remove(work, r.Resolver.Resource)
			}
			return nil
		},
		func() error {
			if routes {
				return c.ports.Routes.Remove(work, r.Resource)
			}
			return nil
		},
		func() error {
			if engine {
				return c.ports.Engine.Stop(work, r.Engine.Resource)
			}
			return nil
		},
	} {
		if err := c.recoveryFence(work, generation); err != nil {
			return err
		}
		if err := remove(); err != nil {
			return err
		}
	}
	if err := c.save(work, &r, "removeFilter"); err != nil {
		return err
	}
	if err := c.recoveryFence(work, generation); err != nil {
		return err
	}
	if r.BlockAttempted {
		if err := c.ports.Filter.Remove(work, r.Resource); err != nil {
			block := r.Filter
			block.TunnelInterface = ""
			return errors.Join(err, c.ports.Filter.Apply(context.Background(), block))
		}
	}
	// Nothing follows this write, so a committed one is a finished teardown even
	// if the context expired while it ran: no check after it, unlike save.
	if err := work.Err(); err != nil {
		return c.holdAfterStop(r, err)
	}
	r.Attempted = "stopped"
	if err := c.ports.Journal.Save(work, r); err != nil {
		return c.holdAfterStop(r, err)
	}
	return nil
}

// holdAfterStop restores the block after the last write failed. That write may
// still have reached the disk, and a stopped record is never reconciled, so the
// hold is recorded again.
func (c *Lifecycle) holdAfterStop(r LifecycleRecord, cause error) error {
	if !r.BlockAttempted {
		return cause
	}
	saveErr := c.save(context.Background(), &r, "rollback")
	block := r.Filter
	block.TunnelInterface = ""
	return errors.Join(cause, saveErr, c.ports.Filter.Apply(context.Background(), block))
}

func (c *Lifecycle) recoveryFence(ctx context.Context, generation contract.Generation) error {
	var current contract.Generation
	if err := c.loop.Do(ctx, func(l *Lane) { current = l.Generation() }); err != nil {
		return err
	}
	if current != generation {
		return ErrLifecycleStale
	}
	return nil
}

func validateRecovery(r LifecycleRecord, generation contract.Generation) error {
	valid := func(v ports.Resource) bool { return v.Fence == r.Fence && v.ID != "" && v.Identity != "" }
	if r.Fence.Generation != generation || generation == 0 || r.Fence.Owner == "" || r.Fence.ProfileID == "" || !valid(r.Resource) || r.Routes.Resource != r.Resource || r.Filter.Resource != r.Resource || !r.Filter.Block {
		return ErrRecoveryOwnership
	}
	switch r.Attempted {
	case "intent", "block", "engine", "routes", "resolver", "filter", "verify", "rollback", "removeFilter",
		"maintenance-block", "maintenance-rebind", "maintenance-routes", "maintenance-resolver", "maintenance-filter", "maintenance-verify":
	default:
		return journal.ErrInvalid
	}
	if r.Engine.Resource.ID != "" && (!valid(r.Engine.Resource) || r.Engine.Name == "" || r.Engine.Index == 0 || r.Engine.Index > 2147483647) {
		return ErrRecoveryOwnership
	}
	if r.ResolverAttempted && (!valid(r.Resolver.Resource) || r.Engine.Resource.ID == "" || r.Resolver.Resource.Identity != r.Engine.Resource.Identity || r.Resolver.Resource.ID != strconv.FormatUint(r.Engine.Index, 10)) {
		return ErrRecoveryOwnership
	}
	if (r.RoutesAttempted || r.ResolverAttempted) && !r.BlockAttempted {
		return ErrRecoveryOwnership
	}
	return nil
}
