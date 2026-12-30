// SPDX-License-Identifier: MIT
package controller

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type bootFake struct {
	state                []byte
	records              map[contract.ProfileID]contract.Registration
	secrets              map[string][]byte
	failSave, failDelete bool
	failPut              bool
}

func (f *bootFake) Load(context.Context) ([]byte, error) { return bytes.Clone(f.state), nil }
func (f *bootFake) Save(_ context.Context, b []byte) error {
	if f.failSave {
		return errors.New("save failed")
	}
	f.state = bytes.Clone(b)
	return nil
}
func (f *bootFake) Get(p ports.Principal, id contract.ProfileID) (contract.Registration, error) {
	r, ok := f.records[id]
	if !ok {
		return r, contract.Failure{Code: contract.ProfileNotFound}
	}
	if r.Owner != p.Owner {
		return r, contract.Failure{Code: contract.NotAuthorised}
	}
	return r, nil
}
func (f *bootFake) GetSecret(_ context.Context, o contract.OwnerID, k string) ([]byte, error) {
	b, ok := f.secrets[string(o)+k]
	if !ok {
		return nil, errors.New("missing")
	}
	return bytes.Clone(b), nil
}
func (f *bootFake) PutSecret(_ context.Context, o contract.OwnerID, k string, b []byte) error {
	if f.failPut {
		return errors.New("put failed")
	}
	f.secrets[string(o)+k] = bytes.Clone(b)
	return nil
}
func (f *bootFake) DeleteSecret(_ context.Context, o contract.OwnerID, k string) error {
	if f.failDelete {
		return errors.New("delete failed")
	}
	delete(f.secrets, string(o)+k)
	return nil
}
func bootFixture(t *testing.T) (*Boot, *bootFake, ports.Principal) {
	t.Helper()
	f := &bootFake{records: map[contract.ProfileID]contract.Registration{"a": {ProfileID: "a", Owner: "owner", Revision: 1}, "b": {ProfileID: "b", Owner: "owner", Revision: 1}}, secrets: map[string][]byte{}}
	b, err := NewBoot(f, f, f, func(_ contract.Registration, v []byte) error {
		if !bytes.Equal(v, []byte("synthetic")) {
			return errors.New("invalid bundle")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, f, ports.Principal{Owner: "owner"}
}
func TestBootPersistenceSelectionAndOwnership(t *testing.T) {
	ctx := context.Background()
	b, f, p := bootFixture(t)
	if err := b.SetEnabled(ctx, p, "a", 1, true, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(f.state, []byte("synthetic")) {
		t.Fatal("secret in state")
	}
	restarted, err := NewBoot(f, f, f, b.validate)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restarted.Select(ctx, nil, "", false)
	if err != nil || got == nil || got.ProfileID != "a" {
		t.Fatalf("selection: %v %v", got, err)
	}
	got, err = restarted.Select(ctx, nil, "a", false)
	if err != nil || got != nil {
		t.Fatalf("armed selection: %v %v", got, err)
	}
	if err = restarted.SetEnabled(ctx, p, "b", 1, true, []byte("synthetic")); err == nil {
		t.Fatal("allowed second boot")
	}
	if err = restarted.SetEnabled(ctx, ports.Principal{Owner: "other"}, "a", 1, false, nil); err == nil {
		t.Fatal("allowed foreign owner")
	}
	if err = restarted.SetEnabled(ctx, p, "a", 2, false, nil); !errors.Is(err, ErrBootStale) {
		t.Fatalf("stale: %v", err)
	}
	if err = restarted.SetEnabled(ctx, p, "a", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if err = restarted.SetEnabled(ctx, p, "a", 1, true, nil); err != nil {
		t.Fatal(err)
	}
}
func TestBootRetentionExpiryAndReplay(t *testing.T) {
	ctx := context.Background()
	b, f, p := bootFixture(t)
	now := time.Unix(100, 0)
	if err := b.SetEnabled(ctx, p, "a", 1, true, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if err := b.SetClaim(ctx, p, "a", 1, BootClaim{Armed: true, TransientUntil: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetEnabled(ctx, p, "a", 1, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.Sweep(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(f.secrets) != 1 {
		t.Fatal("armed bundle removed")
	}
	if err := b.SetClaim(ctx, p, "a", 1, BootClaim{TransientUntil: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := b.Sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(f.secrets) != 1 {
		t.Fatal("unexpired bundle removed")
	}
	f.failDelete = true
	if err := b.Sweep(ctx, now.Add(time.Minute)); err == nil {
		t.Fatal("delete failure missing")
	}
	f.failDelete = false
	restarted, _ := NewBoot(f, f, f, b.validate)
	if err := restarted.Sweep(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(f.secrets) != 0 {
		t.Fatal("expiry not replayed")
	}
}
func TestBootFailureKeepsStateAndSecrets(t *testing.T) {
	ctx := context.Background()
	b, f, p := bootFixture(t)
	if err := b.SetEnabled(ctx, p, "a", 1, true, nil); !errors.Is(err, ErrBootSecretsUnavailable) {
		t.Fatalf("missing: %v", err)
	}
	if err := b.SetEnabled(ctx, p, "a", 1, true, []byte("invalid")); err == nil {
		t.Fatal("invalid accepted")
	}
	if err := b.SetEnabled(ctx, p, "a", 1, true, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	f.failSave = true
	if err := b.SetEnabled(ctx, p, "a", 1, false, nil); err == nil {
		t.Fatal("save failure missing")
	}
	f.failSave = false
	got, err := b.Select(ctx, nil, "", false)
	if err != nil || got == nil {
		t.Fatalf("failed save changed intent: %v", err)
	}
	f.state = []byte("broken")
	if err := b.Sweep(ctx, time.Now()); err == nil {
		t.Fatal("corrupt state accepted")
	}
	if len(f.secrets) != 1 {
		t.Fatal("deleted on unreadable state")
	}
}

func TestBootFailedReplacementStaysStale(t *testing.T) {
	ctx := context.Background()
	b, f, p := bootFixture(t)
	if err := b.SetEnabled(ctx, p, "a", 1, true, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	f.records["a"] = contract.Registration{ProfileID: "a", Owner: "owner", Revision: 2}
	f.failPut = true
	if err := b.SetEnabled(ctx, p, "a", 2, true, []byte("synthetic")); err == nil {
		t.Fatal("publication failure missing")
	}
	f.failPut = false
	restarted, err := NewBoot(f, f, f, b.validate)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Select(ctx, nil, "", false); !errors.Is(err, ErrBootStale) {
		t.Fatal("unpublished revision selected", got, err)
	}
	if err := restarted.SetEnabled(ctx, p, "a", 2, true, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Select(ctx, nil, "", false); err != nil || got.Revision != 2 {
		t.Fatal(got, err)
	}
}
