// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// BootStateStore is the sole durable writer for this state. Load returns nil for
// a new store; Save atomically replaces and flushes the entire document. A
// service must use one Boot instance and route all claim changes through it.
// Secret bytes must never be included in this document.
type BootStateStore interface {
	Load(context.Context) ([]byte, error)
	Save(context.Context, []byte) error
}
type BootRegistry interface {
	Get(ports.Principal, contract.ProfileID) (contract.Registration, error)
}

// BootSecrets stores sealed, owner-bound bundles. Get returns an owned buffer.
type BootSecrets interface {
	GetSecret(context.Context, contract.OwnerID, string) ([]byte, error)
	PutSecret(context.Context, contract.OwnerID, string, []byte) error
	DeleteSecret(context.Context, contract.OwnerID, string) error
}

var ErrBootSecretsUnavailable = errors.New("boot secrets unavailable")
var ErrBootStale = errors.New("boot registration changed")

// BootClaim describes externally owned retention claims. An expiry applies
// only to a transient claim; boot, armed and intended claims do not expire.
type BootClaim struct {
	Intended       bool      `json:"intended,omitempty"`
	Armed          bool      `json:"armed,omitempty"`
	TransientUntil time.Time `json:"transientUntil,omitempty"`
}
type bootEntry struct {
	Owner         contract.OwnerID  `json:"owner"`
	Revision      contract.Revision `json:"revision"`
	Enabled       bool              `json:"enabled,omitempty"`
	Claim         BootClaim         `json:"claim"`
	PendingDelete bool              `json:"pendingDelete,omitempty"`
}
type bootDocument struct {
	Version int                              `json:"version"`
	Entries map[contract.ProfileID]bootEntry `json:"entries"`
}

// Boot serialises publication, claim changes and deletion, including the
// retention check and delete. The supplied validator must verify the bundle
// against the current registration and must not retain its byte slice.
type Boot struct {
	mu       sync.Mutex
	store    BootStateStore
	registry BootRegistry
	secrets  BootSecrets
	validate func(contract.Registration, []byte) error
}

func NewBoot(store BootStateStore, registry BootRegistry, secrets BootSecrets, validate func(contract.Registration, []byte) error) (*Boot, error) {
	if store == nil || registry == nil || secrets == nil || validate == nil {
		return nil, errors.New("nil boot dependency")
	}
	return &Boot{store: store, registry: registry, secrets: secrets, validate: validate}, nil
}
func (b *Boot) load(ctx context.Context) (bootDocument, error) {
	raw, err := b.store.Load(ctx)
	if err != nil {
		return bootDocument{}, err
	}
	if raw == nil {
		return bootDocument{Version: 1, Entries: map[contract.ProfileID]bootEntry{}}, nil
	}
	var d bootDocument
	if err := json.Unmarshal(raw, &d); err != nil || d.Version != 1 || d.Entries == nil {
		return bootDocument{}, errors.New("invalid boot state")
	}
	for id, e := range d.Entries {
		if id == "" || e.Owner == "" || e.Revision == 0 {
			return bootDocument{}, errors.New("invalid boot state")
		}
	}
	return d, nil
}
func (b *Boot) save(ctx context.Context, d bootDocument) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return b.store.Save(ctx, raw)
}
func bootKey(id contract.ProfileID) string        { return "bundle/" + string(id) }
func bootFailure(code contract.FailureCode) error { return contract.Failure{Code: code} }
func (b *Boot) registration(p ports.Principal, id contract.ProfileID, rev contract.Revision) (contract.Registration, error) {
	if p.Owner == "" || id == "" || rev == 0 {
		return contract.Registration{}, bootFailure(contract.MalformedMessage)
	}
	r, err := b.registry.Get(p, id)
	if err != nil {
		return r, err
	}
	if r.Owner != p.Owner || r.ProfileID != id {
		return r, bootFailure(contract.NotAuthorised)
	}
	if r.Revision != rev {
		return r, ErrBootStale
	}
	return r, nil
}

// SetEnabled publishes and validates a bundle before committing the boot flag.
// A nil payload reuses the stored bundle. Callers own and wipe payload; this
// method wipes only buffers obtained from the secret store.
func (b *Boot) SetEnabled(ctx context.Context, p ports.Principal, id contract.ProfileID, revision contract.Revision, enabled bool, payload []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, err := b.registration(p, id, revision)
	if err != nil {
		return err
	}
	d, err := b.load(ctx)
	if err != nil {
		return err
	}
	e, exists := d.Entries[id]
	if exists && e.Owner != p.Owner {
		return bootFailure(contract.NotAuthorised)
	}
	if enabled {
		for other, item := range d.Entries {
			if other != id && item.Enabled {
				return bootFailure(contract.MultipleBootProfiles)
			}
		}
		data := payload
		if data == nil {
			data, err = b.secrets.GetSecret(ctx, p.Owner, bootKey(id))
			if err != nil {
				return errors.Join(ErrBootSecretsUnavailable, err)
			}
			defer clear(data)
		}
		if err = b.validate(r, data); err != nil {
			return err
		}
		if payload != nil {
			// Record the prospective bundle before publication so crash replay can
			// find it even when the subsequent boot-flag commit is lost.
			// An enabled entry stays on its committed revision until the new
			// bundle is published, or a failed update would start under it.
			e.Owner = p.Owner
			if !e.Enabled {
				e.Revision = revision
			}
			if !e.Enabled && !e.Claim.Intended && !e.Claim.Armed && e.Claim.TransientUntil.IsZero() {
				e.PendingDelete = true
			}
			d.Entries[id] = e
			if err = b.save(ctx, d); err != nil {
				return err
			}
			if err = b.secrets.PutSecret(ctx, p.Owner, bootKey(id), payload); err != nil {
				return err
			}
		}
	}
	// Recheck after the potentially slow secret operation; the registry must
	// serialize registration mutations with this operation in the composition.
	if _, err = b.registration(p, id, revision); err != nil {
		return err
	}
	e.Owner, e.Revision, e.Enabled = p.Owner, revision, enabled
	if enabled {
		e.PendingDelete = false
	}
	d.Entries[id] = e
	return b.save(ctx, d)
}

// SetClaim persists current intent/armed/transient retention. A later claim
// supersedes a pending deletion. The caller supplies authenticated ownership.
func (b *Boot) SetClaim(ctx context.Context, p ports.Principal, id contract.ProfileID, revision contract.Revision, claim BootClaim) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.registration(p, id, revision); err != nil {
		return err
	}
	d, err := b.load(ctx)
	if err != nil {
		return err
	}
	e := d.Entries[id]
	if e.Owner != "" && e.Owner != p.Owner {
		return bootFailure(contract.NotAuthorised)
	}
	e.Owner, e.Revision, e.Claim = p.Owner, revision, claim
	if claim.Intended || claim.Armed || !claim.TransientUntil.IsZero() {
		e.PendingDelete = false
	}
	d.Entries[id] = e
	return b.save(ctx, d)
}
func retained(e bootEntry, now time.Time) bool {
	return e.Enabled || e.Claim.Intended || e.Claim.Armed || (!e.Claim.TransientUntil.IsZero() && now.Before(e.Claim.TransientUntil))
}

// Release records deletion durably before deleting. Replay is safe after a
// crash; a new claim always cancels the pending deletion before it can run.
func (b *Boot) Release(ctx context.Context, p ports.Principal, id contract.ProfileID, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, err := b.load(ctx)
	if err != nil {
		return err
	}
	e, ok := d.Entries[id]
	if !ok {
		return bootFailure(contract.ProfileNotFound)
	}
	if p.Owner == "" || p.Owner != e.Owner {
		return bootFailure(contract.NotAuthorised)
	}
	if retained(e, now) {
		return nil
	}
	e.PendingDelete = true
	d.Entries[id] = e
	if err = b.save(ctx, d); err != nil {
		return err
	}
	if err = b.secrets.DeleteSecret(ctx, e.Owner, bootKey(id)); err != nil {
		return err
	}
	delete(d.Entries, id)
	return b.save(ctx, d)
}

// Sweep replays recorded deletions and expires unclaimed entries. Unreadable
// state stops the sweep without deleting anything; individual failures remain
// durable for the next pass. The secret store's delete must be idempotent.
func (b *Boot) Sweep(ctx context.Context, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, err := b.load(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for id, e := range d.Entries {
		if retained(e, now) {
			continue
		}
		if !e.PendingDelete {
			e.PendingDelete = true
			d.Entries[id] = e
			if err = b.save(ctx, d); err != nil {
				return errors.Join(append(errs, err)...)
			}
		}
		if err = b.secrets.DeleteSecret(ctx, e.Owner, bootKey(id)); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(d.Entries, id)
		if err = b.save(ctx, d); err != nil {
			return errors.Join(append(errs, err)...)
		}
	}
	return errors.Join(errs...)
}

// Select chooses persisted intent first. An armed boot profile is left for the
// on-demand coordinator. Recovery and generation reservation precede starting.
func (b *Boot) Select(ctx context.Context, intended *contract.Registration, armed contract.ProfileID, suppressed bool) (*contract.Registration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, err := b.load(ctx)
	if err != nil {
		return nil, err
	}
	var id contract.ProfileID
	var e bootEntry
	for k, v := range d.Entries {
		if v.Enabled {
			if id != "" {
				return nil, bootFailure(contract.MultipleBootProfiles)
			}
			id, e = k, v
		}
	}
	if intended != nil {
		copy := *intended
		return &copy, nil
	}
	if suppressed || id == "" || id == armed {
		return nil, nil
	}
	r, err := b.registration(ports.Principal{Owner: e.Owner}, id, e.Revision)
	if err != nil {
		return nil, err
	}
	return &r, nil
}
