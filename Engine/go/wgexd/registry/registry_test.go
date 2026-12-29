// SPDX-License-Identifier: MIT
package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type memoryRepo struct {
	records map[contract.ProfileID]contract.Registration
	fail    error
}

func (m *memoryRepo) Load(id contract.ProfileID) (*contract.Registration, error) {
	v, ok := m.records[id]
	if !ok {
		return nil, nil
	}
	c := clone(v)
	return &c, nil
}
func (m *memoryRepo) Save(v contract.Registration) error {
	if m.fail != nil {
		return m.fail
	}
	m.records[v.ProfileID] = clone(v)
	return nil
}
func (m *memoryRepo) Delete(id contract.ProfileID) error {
	if m.fail != nil {
		return m.fail
	}
	delete(m.records, id)
	return nil
}
func (m *memoryRepo) All() ([]contract.Registration, error) {
	if m.fail != nil {
		return nil, m.fail
	}
	result := []contract.Registration{}
	for _, v := range m.records {
		result = append(result, clone(v))
	}
	return result, nil
}
func code(t *testing.T, err error, want contract.FailureCode) {
	t.Helper()
	var f contract.Failure
	if !errors.As(err, &f) || f.Code != want {
		t.Fatalf("got %v, want failure %d", err, want)
	}
}
func TestRegistrationCASAndOwnership(t *testing.T) {
	repo := &memoryRepo{records: map[contract.ProfileID]contract.Registration{}}
	r := New(repo)
	alice := ports.Principal{Owner: "alice"}
	bob := ports.Principal{Owner: "bob", Administrator: true}
	original := json.RawMessage(`{"name":"first","peers":[{"address":"192.0.2.1"}]}`)
	if rev, err := r.Install(alice, "p1", original, nil); err != nil || rev != 1 {
		t.Fatalf("create: %d %v", rev, err)
	}
	original[9] = 'X'
	if rev, err := r.Install(alice, "p1", json.RawMessage(`{"peers":[{"address":"192.0.2.1"}],"name":"first"}`), nil); err != nil || rev != 1 {
		t.Fatalf("retry: %d %v", rev, err)
	}
	_, err := r.Install(bob, "p1", json.RawMessage(`{"name":"first"}`), nil)
	code(t, err, contract.NotAuthorised)
	_, err = r.Revision(bob, "p1")
	code(t, err, contract.NotAuthorised)
	_, err = r.Install(alice, "p1", json.RawMessage(`{"name":"changed"}`), nil)
	code(t, err, contract.RevisionConflict)
	one := contract.Revision(1)
	if rev, err := r.Install(alice, "p1", json.RawMessage(`{"name":"changed"}`), &one); err != nil || rev != 2 {
		t.Fatalf("update: %d %v", rev, err)
	}
	_, err = r.Install(alice, "p1", json.RawMessage(`{"name":"other"}`), &one)
	code(t, err, contract.RevisionConflict)
	_, err = r.Install(alice, "new", json.RawMessage(`{"name":"new"}`), &one)
	code(t, err, contract.RevisionConflict)
	if _, err = r.Install(bob, "p2", json.RawMessage(`{"name":"bob"}`), nil); err != nil {
		t.Fatal(err)
	}
	list, err := r.List(alice)
	if err != nil || len(list) != 1 || list[0].ProfileID != "p1" {
		t.Fatalf("list: %v %v", list, err)
	}
	list[0].Profile[0] = 'X'
	got, err := r.Get(alice, "p1")
	if err != nil || !json.Valid(got.Profile) {
		t.Fatal("list aliases stored data")
	}
	code(t, r.Remove(bob, "p1"), contract.NotAuthorised)
	if err = r.Remove(alice, "p1"); err != nil {
		t.Fatal(err)
	}
	if rev, err := r.Revision(alice, "p1"); err != nil || rev != nil {
		t.Fatalf("removed revision: %v %v", rev, err)
	}
}
func TestConcurrentCAS(t *testing.T) {
	repo := &memoryRepo{records: map[contract.ProfileID]contract.Registration{}}
	r := New(repo)
	p := ports.Principal{Owner: "alice"}
	if _, err := r.Install(p, "id", json.RawMessage(`{"name":"initial"}`), nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	successes := make(chan int, 20)
	one := contract.Revision(1)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := r.Install(p, "id", json.RawMessage(fmt.Sprintf(`{"name":"candidate-%d"}`, i)), &one)
			var f contract.Failure
			if err == nil {
				successes <- i
			} else if !errors.As(err, &f) || f.Code != contract.RevisionConflict {
				// Not code: Fatalf may only run on the test goroutine.
				t.Errorf("got %v, want a revision conflict", err)
			}
		}(i)
	}
	wg.Wait()
	close(successes)
	if len(successes) != 1 {
		t.Fatalf("successes: %d", len(successes))
	}
}
func TestFailuresAndOverflow(t *testing.T) {
	repo := &memoryRepo{records: map[contract.ProfileID]contract.Registration{}}
	r := New(repo)
	p := ports.Principal{Owner: "alice"}
	for _, raw := range []string{"", "null", "[]", `{} {}`} {
		_, err := r.Install(p, "p", json.RawMessage(raw), nil)
		code(t, err, contract.MalformedMessage)
	}
	repo.records["p"] = contract.Registration{ProfileID: "p", Owner: p.Owner, Revision: math.MaxUint64, Profile: json.RawMessage(`{"name":"old"}`)}
	max := contract.Revision(math.MaxUint64)
	_, err := r.Install(p, "p", json.RawMessage(`{"name":"new"}`), &max)
	code(t, err, contract.RevisionConflict)
	sentinel := errors.New("store unavailable")
	repo.fail = sentinel
	if err = r.Remove(p, "p"); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if _, err = r.List(p); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if _, err = r.Install(p, "q", json.RawMessage(`{"name":"new"}`), nil); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if _, ok := repo.records["q"]; ok {
		t.Fatal("failed save changed state")
	}
}
