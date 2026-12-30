// SPDX-License-Identifier: MIT
package state

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/controller"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state")
	s, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s, p
}
func TestStateAndOwnerIsolation(t *testing.T) {
	s, p := newStore(t)
	c := context.Background()
	fixture := []byte("synthetic encrypted bundle")
	if len(fixture) == 0 {
		t.Fatal("empty fixture")
	}
	if e := s.Write(c, "journal.json", fixture); e != nil {
		t.Fatal(e)
	}
	if e := s.PutSecret(c, "uid:1000", "key", fixture); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Read(c, "journal.json"); e != nil || !bytes.Equal(got, fixture) {
		t.Fatalf("read %q %v", got, e)
	}
	if got, e := s.GetSecret(c, "uid:1001", "key"); e != nil || got != nil {
		t.Fatalf("owner isolation %q %v", got, e)
	}
	if got, e := s.GetSecret(c, "uid:1000", "key"); e != nil || !bytes.Equal(got, fixture) {
		t.Fatalf("secret %q %v", got, e)
	}
	for _, d := range []string{p, filepath.Join(p, "records"), filepath.Join(p, "secrets")} {
		st, e := os.Stat(d)
		if e != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("directory %s %v %v", d, st, e)
		}
	}
	entries, e := os.ReadDir(filepath.Join(p, "secrets"))
	if e != nil || len(entries) != 1 {
		t.Fatalf("entries %v %v", entries, e)
	}
	st, e := entries[0].Info()
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("file mode %v %v", st, e)
	}
	if e = s.DeleteSecret(c, "uid:1001", "key"); e != nil {
		t.Fatal(e)
	}
	if got, _ := s.GetSecret(c, "uid:1000", "key"); !bytes.Equal(got, fixture) {
		t.Fatal("other owner deleted secret")
	}
	if e = s.DeleteSecret(c, "uid:1000", "key"); e != nil {
		t.Fatal(e)
	}
	if e = s.Delete(c, "journal.json"); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Read(c, "journal.json"); e != nil || got != nil {
		t.Fatalf("deleted %q %v", got, e)
	}
}
func TestUnsafePaths(t *testing.T) {
	s, p := newStore(t)
	c := context.Background()
	for _, n := range []string{"", ".", "..", "../escape", "a/b", ".wgex-tmp-x"} {
		if e := s.Write(c, n, []byte("fixture")); !errors.Is(e, ErrUnsafe) {
			t.Fatalf("%q: %v", n, e)
		}
	}
	target := filepath.Join(t.TempDir(), "target")
	if e := os.WriteFile(target, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(p, "records", "link")
	if e := os.Symlink(target, link); e != nil {
		t.Fatal(e)
	}
	for _, fn := range []func() error{func() error { _, e := s.Read(c, "link"); return e }, func() error { return s.Write(c, "link", []byte("replacement")) }, func() error { return s.Delete(c, "link") }} {
		if e := fn(); !errors.Is(e, ErrUnsafe) {
			t.Fatalf("symlink: %v", e)
		}
	}
	if got, _ := os.ReadFile(target); string(got) != "untouched" {
		t.Fatal("symlink target changed")
	}
	if _, e := Open(filepath.Join(p, "records", "link", "child")); e == nil {
		t.Fatal("followed parent symlink")
	}
	if e := os.WriteFile(filepath.Join(p, "records", "wide"), []byte("fixture"), 0644); e != nil {
		t.Fatal(e)
	}
	// The creation mask may have narrowed the mode asked for.
	if e := os.Chmod(filepath.Join(p, "records", "wide"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Read(c, "wide"); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("permissions %v", e)
	}
	if e := os.Link(target, filepath.Join(p, "records", "hard")); e != nil {
		t.Fatal(e)
	}
	if e := s.Write(c, "hard", []byte("x")); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("hard link %v", e)
	}
	if os.Geteuid() == 0 {
		f := filepath.Join(p, "records", "wrong-owner")
		if e := os.WriteFile(f, []byte("fixture"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(f, 1, -1); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Read(c, "wrong-owner"); !errors.Is(e, ErrUnsafe) {
			t.Fatalf("owner %v", e)
		}
	}
}
func TestCrashAndAtomicReplacement(t *testing.T) {
	s, p := newStore(t)
	c := context.Background()
	old := bytes.Repeat([]byte("old"), 1024)
	next := bytes.Repeat([]byte("new"), 1024)
	if e := s.Write(c, "journal", old); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(p, "records", ".wgex-tmp-interrupted"), next, 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.PutSecret(c, "uid:1000", "key", old); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(p, "secrets", ".wgex-tmp-interrupted"), next, 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if got, e := s.Read(c, "journal"); e != nil || !bytes.Equal(got, old) {
		t.Fatalf("recovery %v", e)
	}
	if got, e := s.GetSecret(c, "uid:1000", "key"); e != nil || !bytes.Equal(got, old) {
		t.Fatalf("secret recovery %v", e)
	}
	for _, d := range []string{"records", "secrets"} {
		if entries, e := os.ReadDir(filepath.Join(p, d)); e != nil || len(entries) != 1 {
			t.Fatalf("interrupted write left in %s: %v %v", d, entries, e)
		}
	}
	cancelled, cancel := context.WithCancel(c)
	cancel()
	if e = s.Write(cancelled, "journal", next); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if got, _ := s.Read(c, "journal"); !bytes.Equal(got, old) {
		t.Fatal("cancel changed state")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if e := s.Write(c, "journal", next); e != nil {
					t.Error(e)
				}
				b, e := s.Read(c, "journal")
				if e != nil || !(bytes.Equal(b, old) || bytes.Equal(b, next)) {
					t.Errorf("partial read %v", e)
				}
			}
		}()
	}
	wg.Wait()
}

type bootState struct{ store *Store }

func (b bootState) Load(c context.Context) ([]byte, error) { return b.store.Read(c, "boot.json") }
func (b bootState) Save(c context.Context, data []byte) error {
	return b.store.Write(c, "boot.json", data)
}

type bootRegistry struct{}

func (bootRegistry) Get(p ports.Principal, id contract.ProfileID) (contract.Registration, error) {
	return contract.Registration{ProfileID: id, Owner: p.Owner, Revision: 1}, nil
}

func TestStartBeforeLoginKeepsItsSecretsInTheStore(t *testing.T) {
	s, path := newStore(t)
	c := context.Background()
	validate := func(_ contract.Registration, b []byte) error {
		if string(b) != "synthetic" {
			return errors.New("invalid bundle")
		}
		return nil
	}
	b, e := controller.NewBoot(bootState{s}, bootRegistry{}, s, validate)
	if e != nil {
		t.Fatal(e)
	}
	p := ports.Principal{Owner: "uid:1000"}
	if e = b.SetEnabled(c, p, "profile", 1, true, []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	// Without a payload the stored bundle is read back and validated.
	if e = b.SetEnabled(c, p, "profile", 1, true, nil); e != nil {
		t.Fatal(e)
	}
	if e = b.SetEnabled(c, p, "profile", 1, false, nil); e != nil {
		t.Fatal(e)
	}
	if e = b.Sweep(c, time.Now()); e != nil {
		t.Fatal(e)
	}
	if entries, e := os.ReadDir(filepath.Join(path, "secrets")); e != nil || len(entries) != 0 {
		t.Fatalf("bundle left behind: %v %v", entries, e)
	}
}

// failSync makes every directory sync fail until the returned function is
// called, and counts the syncs that succeed after that.
func failSync(t *testing.T) (restore func(), synced func() int) {
	t.Helper()
	actual, broken, count := fsync, true, 0
	fsync = func(fd int) error {
		if broken {
			return errors.New("injected sync failure")
		}
		count++
		return actual(fd)
	}
	t.Cleanup(func() { fsync = actual })
	return func() { broken = false }, func() int { return count }
}
func TestUnsyncedWriteIsSyncedWhenTheStoreOpens(t *testing.T) {
	s, p := newStore(t)
	c := context.Background()
	restore, synced := failSync(t)
	if e := s.Write(c, "journal.log", []byte("step")); !errors.Is(e, ErrPublishUncertain) {
		t.Fatal(e)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if again, e := Open(p); e == nil {
		again.Close()
		t.Fatal("opened without a sync")
	}
	restore()
	again, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	// The parent, the root once for each folder in it, then records and secrets themselves.
	if synced() != 5 {
		t.Fatalf("synced %d times, want 5", synced())
	}
	if got, e := again.Read(c, "journal.log"); e != nil || string(got) != "step" {
		t.Fatalf("read %q %v", got, e)
	}
}
func TestRepeatedDeleteSyncsBeforeItSucceeds(t *testing.T) {
	s, _ := newStore(t)
	c := context.Background()
	if e := s.PutSecret(c, "uid:1000", "key", []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	restore, synced := failSync(t)
	for range 2 {
		if e := s.DeleteSecret(c, "uid:1000", "key"); e == nil {
			t.Fatal("deletion confirmed without a sync")
		}
	}
	restore()
	if e := s.DeleteSecret(c, "uid:1000", "key"); e != nil || synced() != 1 {
		t.Fatal(e, synced())
	}
}
func TestRefuseDirectoryOwnershipAndModes(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "bad")
	if e := os.Mkdir(p, 0755); e != nil {
		t.Fatal(e)
	}
	// The creation mask may have narrowed the mode asked for.
	if e := os.Chmod(p, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(p); !errors.Is(e, ErrUnsafe) {
		t.Fatalf("mode %v", e)
	}
	if os.Geteuid() == 0 {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, 1, -1); e != nil {
			t.Fatal(e)
		}
		if _, e := Open(p); !errors.Is(e, ErrUnsafe) {
			t.Fatalf("owner %v", e)
		}
	}
}

func TestOpenRetriesAFailedParentSync(t *testing.T) {
	for _, name := range []string{"parent", "store"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "state")
			failing := map[string]string{"parent": parent, "store": path}[name]
			actual, broken := fsync, true
			fsync = func(fd int) error {
				var got, want unix.Stat_t
				if broken && unix.Fstat(fd, &got) == nil && unix.Stat(failing, &want) == nil && got.Dev == want.Dev && got.Ino == want.Ino {
					return errors.New("injected sync failure")
				}
				return actual(fd)
			}
			defer func() { fsync = actual }()
			// The third attempt finds every directory already made.
			for range 3 {
				if s, err := Open(path); err == nil {
					s.Close()
					t.Fatal("opened without the parent sync")
				}
			}
			broken = false
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
		})
	}
}
