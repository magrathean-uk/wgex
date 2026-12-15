// SPDX-License-Identifier: MIT
// Package registry serialises profile registration and daemon-owned revisions.
package registry

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"reflect"
	"sort"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// Repository stores registrations atomically and durably. Load returns nil for
// an absent ID. All returns a complete snapshot or an error. Save and Delete
// must leave the old state intact on failure. The registry must be the sole
// writer, with one Registry instance per repository, including across restarts.
// Profile validation and removal of secret material belong at the profile
// boundary before a registration reaches this package.
type Repository interface {
	Load(contract.ProfileID) (*contract.Registration, error)
	Save(contract.Registration) error
	Delete(contract.ProfileID) error
	All() ([]contract.Registration, error)
}

type Registry struct {
	mu   sync.Mutex
	repo Repository
}

func New(repo Repository) *Registry { return &Registry{repo: repo} }

func failure(code contract.FailureCode) error { return contract.Failure{Code: code} }
func clone(r contract.Registration) contract.Registration {
	r.Profile = append(json.RawMessage(nil), r.Profile...)
	return r
}

// object parses a single JSON object without losing integer precision. This
// permits equivalent JSON encodings to be treated as idempotent retries.
func object(raw json.RawMessage) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, failure(contract.MalformedMessage)
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, failure(contract.MalformedMessage)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, failure(contract.MalformedMessage)
	}
	return v, nil
}

// Install uses the authenticated principal as owner, never a body-supplied
// owner. A nil expected revision creates a profile; existing identical content
// is an idempotent retry regardless of the expected revision.
func (r *Registry) Install(principal ports.Principal, id contract.ProfileID, profile json.RawMessage, expected *contract.Revision) (contract.Revision, error) {
	if principal.Owner == "" || id == "" {
		return 0, failure(contract.MalformedMessage)
	}
	value, err := object(profile)
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old, err := r.repo.Load(id)
	if err != nil {
		return 0, err
	}
	if old != nil {
		if old.Owner != principal.Owner {
			return 0, failure(contract.NotAuthorised)
		}
		previous, err := object(old.Profile)
		if err != nil {
			return 0, err
		}
		if reflect.DeepEqual(previous, value) {
			return old.Revision, nil
		}
		if expected == nil || *expected != old.Revision || old.Revision == math.MaxUint64 {
			return 0, conflict(old.Revision)
		}
	} else if expected != nil {
		return 0, failure(contract.RevisionConflict)
	}
	revision := contract.Revision(1)
	if old != nil {
		revision = old.Revision + 1
	}
	record := contract.Registration{ProfileID: id, Owner: principal.Owner, Revision: revision, Profile: append(json.RawMessage(nil), profile...)}
	if err := r.repo.Save(record); err != nil {
		return 0, err
	}
	return revision, nil
}

func conflict(revision contract.Revision) error {
	return contract.Failure{Code: contract.RevisionConflict, CurrentRevision: &revision}
}

// Get returns a detached copy and checks the owner even for administrators.
func (r *Registry) Get(principal ports.Principal, id contract.ProfileID) (contract.Registration, error) {
	if principal.Owner == "" || id == "" {
		return contract.Registration{}, failure(contract.MalformedMessage)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, err := r.repo.Load(id)
	if err != nil {
		return contract.Registration{}, err
	}
	if record == nil {
		return contract.Registration{}, failure(contract.ProfileNotFound)
	}
	if record.Owner != principal.Owner {
		return contract.Registration{}, failure(contract.NotAuthorised)
	}
	return clone(*record), nil
}

// Revision returns nil for an absent profile and never discloses another
// owner's revision.
func (r *Registry) Revision(principal ports.Principal, id contract.ProfileID) (*contract.Revision, error) {
	record, err := r.Get(principal, id)
	if f, ok := err.(contract.Failure); ok && f.Code == contract.ProfileNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	revision := record.Revision
	return &revision, nil
}

// List returns only the authenticated owner's registrations in ID order.
func (r *Registry) List(principal ports.Principal) ([]contract.Registration, error) {
	if principal.Owner == "" {
		return nil, failure(contract.MalformedMessage)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	records, err := r.repo.All()
	if err != nil {
		return nil, err
	}
	result := make([]contract.Registration, 0)
	for _, record := range records {
		if record.Owner == principal.Owner {
			result = append(result, clone(record))
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ProfileID < result[j].ProfileID })
	return result, nil
}

// Remove removes only the owner's registration; secret purge is a separate
// operation and requires its own durable recovery protocol.
func (r *Registry) Remove(principal ports.Principal, id contract.ProfileID) error {
	if principal.Owner == "" || id == "" {
		return failure(contract.MalformedMessage)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, err := r.repo.Load(id)
	if err != nil {
		return err
	}
	if record == nil {
		return failure(contract.ProfileNotFound)
	}
	if record.Owner != principal.Owner {
		return failure(contract.NotAuthorised)
	}
	return r.repo.Delete(id)
}
