//go:build linux

// SPDX-License-Identifier: MIT
package resolver

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type confLedger struct{ record *ResolvConfRecord }

func (l *confLedger) Load(context.Context) (*ResolvConfRecord, error)  { return l.record, nil }
func (l *confLedger) Save(_ context.Context, r ResolvConfRecord) error { l.record = &r; return nil }
func (l *confLedger) Clear(context.Context) error                      { l.record = nil; return nil }
func TestResolvConfLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	original := []byte("# Managed by WGEX\nnameserver 192.0.2.1\n")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatal(err)
	}
	ledger := &confLedger{}
	owns := func(context.Context, ports.Resource) (bool, error) { return true, nil }
	r := NewResolvConf(path, ledger, owns)
	res := resource("7", "link")
	intent := ports.ResolverIntent{Resource: res, DefaultRoute: true, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := r.Apply(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, intent); err != nil {
		t.Fatal(err)
	}
	r = NewResolvConf(path, ledger, owns)
	got, err := r.Observe(ctx, res)
	if err != nil || len(got.Servers) != 1 || got.Servers[0] != intent.Servers[0] {
		t.Fatalf("observe: %+v %v", got, err)
	}
	if err := os.WriteFile(path, []byte("external change"), 0644); err != nil {
		t.Fatal(err)
	}
	code(t, r.Remove(ctx, res), contract.ProtectionUnknown)
	if b, _ := os.ReadFile(path); string(b) != "external change" {
		t.Fatal("external change overwritten")
	}
	if err := os.WriteFile(path, ledger.record.Applied, 0644); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove(ctx, res); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != string(original) {
		t.Fatalf("restore %q", b)
	}
	if err := r.Remove(ctx, res); err != nil {
		t.Fatal(err)
	}
}
func TestResolvConfHalfAppliedIsOursAndCanBeRemoved(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	original := []byte("# Managed by WGEX\nnameserver 192.0.2.1\n")
	res := resource("7", "link")
	for _, content := range []string{string(original), "external change"} {
		// Applying stopped after the ledger was written and before the file was, or something else wrote the file later.
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		ledger := &confLedger{record: &ResolvConfRecord{Resource: res, Original: original, Applied: []byte("applied"), Mode: 0644}}
		r := NewResolvConf(path, ledger, func(context.Context, ports.Resource) (bool, error) { return true, nil })
		got, err := r.Observe(ctx, res)
		code(t, err, contract.ProtectionUnknown)
		if got.Resource != res || got.DefaultRoute || len(got.Servers) != 0 {
			t.Fatalf("observe: %+v", got)
		}
		err = r.Remove(ctx, res)
		if content == string(original) {
			if err != nil || ledger.record != nil {
				t.Fatalf("a half-applied file was not cleaned up: %v", err)
			}
		} else {
			code(t, err, contract.ProtectionUnknown)
		}
		if b, _ := os.ReadFile(path); string(b) != content {
			t.Fatalf("file changed to %q", b)
		}
		// Another resource learns nothing.
		if got, err = r.Observe(ctx, resource("8", "other")); err == nil || got.Resource != (ports.Resource{}) {
			t.Fatalf("foreign resource: %+v %v", got, err)
		}
	}
}
func TestResolvConfRefusals(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(target, []byte("unmanaged"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	r := NewResolvConf(path, &confLedger{}, func(context.Context, ports.Resource) (bool, error) { return true, nil })
	intent := ports.ResolverIntent{Resource: resource("7", "link"), DefaultRoute: true, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	code(t, r.Apply(ctx, intent), contract.HostUnsupportedPlatform)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unmanaged"), 0644); err != nil {
		t.Fatal(err)
	}
	code(t, r.Apply(ctx, intent), contract.HostUnsupportedPlatform)
	intent.Domains = []string{"~example.test"}
	code(t, r.Apply(ctx, intent), contract.HostUnsupportedPlatform)
}

func TestResolvConfManagedLinkAndLostLedger(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	managed := filepath.Join(dir, "managed")
	if err := os.Mkdir(managed, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(managed, "resolv.conf")
	link := filepath.Join(dir, "resolv.conf")
	original := []byte("# Managed by WGEX\nnameserver 192.0.2.1\n")
	if err := os.WriteFile(target, original, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	ledger := &confLedger{}
	owns := func(context.Context, ports.Resource) (bool, error) { return true, nil }
	r := NewManagedResolvConf(link, target, ledger, owns)
	intent := ports.ResolverIntent{Resource: resource("7", "link"), DefaultRoute: true, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	if err := r.Apply(ctx, intent); err != nil {
		t.Fatal(err)
	}
	orphan := &confLedger{}
	fresh := NewManagedResolvConf(link, target, orphan, owns)
	code(t, fresh.Apply(ctx, intent), contract.ProtectionUnknown)
	if orphan.record != nil {
		t.Fatal("adopted orphaned active file")
	}
	if err := r.Remove(ctx, intent.Resource); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(link)
	if err != nil || string(b) != string(original) {
		t.Fatalf("restore %q: %v", b, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("wrong", link); err != nil {
		t.Fatal(err)
	}
	code(t, r.Apply(ctx, intent), contract.HostUnsupportedPlatform)
}

func TestResolvConfRetryNeedsADurableRename(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	original := []byte("# Managed by WGEX\nnameserver 192.0.2.1\n")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatal(err)
	}
	ledger := &confLedger{}
	r := NewResolvConf(path, ledger, func(context.Context, ports.Resource) (bool, error) { return true, nil })
	intent := ports.ResolverIntent{Resource: resource("7", "link"), DefaultRoute: true, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	actual, broken := syncDir, true
	syncDir = func(dir string) error {
		if broken {
			return errors.New("injected sync failure")
		}
		return actual(dir)
	}
	defer func() { syncDir = actual }()
	for range 2 {
		if r.Apply(ctx, intent) == nil {
			t.Fatal("applied without a sync")
		}
	}
	for range 2 {
		if r.Remove(ctx, intent.Resource) == nil || ledger.record == nil {
			t.Fatal("removed without a sync")
		}
	}
	broken = false
	if err := r.Remove(ctx, intent.Resource); err != nil || ledger.record != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != string(original) {
		t.Fatalf("restore %q", b)
	}
}
