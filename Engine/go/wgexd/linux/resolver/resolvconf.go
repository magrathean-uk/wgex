//go:build linux

// SPDX-License-Identifier: MIT
package resolver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// ResolvConfRecord must be persisted durably before the file is changed.
type ResolvConfRecord struct {
	Resource          ports.Resource
	Original, Applied []byte
	Mode              os.FileMode
	Servers           []netip.Addr
}

// ResolvConfLedger persists at most one active record, including across restart.
// Save and Clear must be atomic and durable. The caller must serialise all
// access across processes and ensure no other program writes the managed file.
// A read/rename pair is not a kernel-level compare-and-swap against outsiders.
type ResolvConfLedger interface {
	Load(context.Context) (*ResolvConfRecord, error)
	Save(context.Context, ResolvConfRecord) error
	Clear(context.Context) error
}

// ResolvConf is only for an explicitly dedicated, regular managed file. It
// does not follow symlinks or provide split DNS or underlay lookup. The caller
// must guarantee exclusive control of its directory and file for its lifetime.
// Atomic renames require a dedicated writable parent directory. Production setup
// points /etc/resolv.conf at /etc/wgex/resolv.conf and grants writes only there.
type ResolvConf struct {
	path   string
	link   string
	ledger ResolvConfLedger
	owns   func(context.Context, ports.Resource) (bool, error)
	mu     sync.Mutex
}

var _ ports.Resolver = (*ResolvConf)(nil)

func NewResolvConf(path string, ledger ResolvConfLedger, owns func(context.Context, ports.Resource) (bool, error)) *ResolvConf {
	return &ResolvConf{path: path, ledger: ledger, owns: owns}
}

// NewManagedResolvConf verifies the exact symlink before each operation. The
// caller must set up a trusted, exclusively controlled link and target directory.
func NewManagedResolvConf(link, target string, ledger ResolvConfLedger, owns func(context.Context, ports.Resource) (bool, error)) *ResolvConf {
	return &ResolvConf{path: target, link: link, ledger: ledger, owns: owns}
}
func (r *ResolvConf) check(ctx context.Context, resource ports.Resource) error {
	if err := ctx.Err(); err != nil {
		return failure(err)
	}
	if r.path == "" || r.ledger == nil || r.owns == nil {
		return contract.Failure{Code: contract.HostUnsupportedPlatform}
	}
	if r.link != "" {
		if !filepath.IsAbs(r.path) || !filepath.IsAbs(r.link) {
			return contract.Failure{Code: contract.HostUnsupportedPlatform}
		}
		target, err := os.Readlink(r.link)
		if err != nil || target != r.path {
			return contract.Failure{Code: contract.HostUnsupportedPlatform}
		}
	}
	if resource.ID == "" || resource.Identity == "" || resource.Fence.Owner == "" || resource.Fence.ProfileID == "" || resource.Fence.Generation == 0 {
		return contract.Failure{Code: contract.PortNotOwned}
	}
	ok, err := r.owns(ctx, resource)
	if err != nil {
		return failure(err)
	}
	if !ok {
		return contract.Failure{Code: contract.PortNotOwned}
	}
	return nil
}
func (r *ResolvConf) read() ([]byte, os.FileMode, error) {
	info, err := os.Lstat(r.path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, contract.Failure{Code: contract.HostUnsupportedPlatform}
	}
	b, err := os.ReadFile(r.path)
	return b, info.Mode().Perm(), err
}
func confFailure(err error) error {
	var f contract.Failure
	if errors.As(err, &f) {
		return err
	}
	return failure(err)
}
func (r *ResolvConf) replace(data []byte, mode os.FileMode) error {
	dir := filepath.Dir(r.path)
	f, err := os.CreateTemp(dir, ".wgex-resolv-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, r.path); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir makes the entries of a directory durable; tests replace it to fail.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (r *ResolvConf) Apply(ctx context.Context, intent ports.ResolverIntent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx, intent.Resource); err != nil {
		return err
	}
	if !intent.DefaultRoute || len(intent.Domains) != 0 || len(intent.Servers) == 0 {
		return contract.Failure{Code: contract.HostUnsupportedPlatform}
	}
	var b strings.Builder
	b.WriteString("# WGEX active resolver configuration\n")
	for _, addr := range intent.Servers {
		if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
			return contract.Failure{Code: contract.PortSystem}
		}
		fmt.Fprintf(&b, "nameserver %s\n", addr)
	}
	current, mode, err := r.read()
	if err != nil {
		return confFailure(err)
	}
	record, err := r.ledger.Load(ctx)
	if err != nil {
		return failure(err)
	}
	if record != nil {
		if record.Resource != intent.Resource {
			return contract.Failure{Code: contract.PortNotOwned}
		}
		if !bytes.Equal(current, record.Applied) && !bytes.Equal(current, record.Original) {
			return contract.Failure{Code: contract.ProtectionUnknown}
		}
		if bytes.Equal(current, record.Applied) && bytes.Equal(current, []byte(b.String())) {
			// The rename may be visible although its sync failed last time.
			if err = syncDir(filepath.Dir(r.path)); err != nil {
				return failure(err)
			}
			return nil
		}
		// Do not replace the only recovery record while a previous change is active.
		if !bytes.Equal(current, record.Original) {
			return contract.Failure{Code: contract.ProtectionUnknown}
		}
		copyRecord := *record
		record = &copyRecord
	} else {
		// An orphaned active file is never a fresh opt-in.
		if bytes.HasPrefix(current, []byte("# WGEX active resolver configuration\n")) {
			return contract.Failure{Code: contract.ProtectionUnknown}
		}
		// Explicit marker is an opt-in, not proof against concurrent external writers.
		if !bytes.HasPrefix(current, []byte("# Managed by WGEX\n")) {
			return contract.Failure{Code: contract.HostUnsupportedPlatform}
		}
		record = &ResolvConfRecord{Resource: intent.Resource, Original: append([]byte(nil), current...), Mode: mode}
	}
	record.Applied = []byte(b.String())
	record.Servers = append([]netip.Addr(nil), intent.Servers...)
	if err = r.ledger.Save(ctx, *record); err != nil {
		return failure(err)
	}
	if err = ctx.Err(); err != nil {
		return failure(err)
	}
	if err = r.replace(record.Applied, record.Mode); err != nil {
		return failure(err)
	}
	return nil
}
func (r *ResolvConf) Observe(ctx context.Context, resource ports.Resource) (ports.ResolverIntent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx, resource); err != nil {
		return ports.ResolverIntent{}, err
	}
	record, err := r.ledger.Load(ctx)
	if err != nil {
		return ports.ResolverIntent{}, failure(err)
	}
	if record == nil || record.Resource != resource {
		return ports.ResolverIntent{}, contract.Failure{Code: contract.PortNotOwned}
	}
	current, _, err := r.read()
	if err != nil {
		return ports.ResolverIntent{}, confFailure(err)
	}
	if !bytes.Equal(current, record.Applied) {
		// The ledger names this resource, so a recovery may ask for its removal, which still refuses a file that others wrote.
		return ports.ResolverIntent{Resource: resource}, contract.Failure{Code: contract.ProtectionUnknown}
	}
	return ports.ResolverIntent{Resource: resource, Servers: append([]netip.Addr(nil), record.Servers...), DefaultRoute: true}, nil
}
func (r *ResolvConf) Remove(ctx context.Context, resource ports.Resource) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx, resource); err != nil {
		return err
	}
	record, err := r.ledger.Load(ctx)
	if err != nil {
		return failure(err)
	}
	if record == nil {
		return nil
	}
	if record.Resource != resource {
		return contract.Failure{Code: contract.PortNotOwned}
	}
	current, _, err := r.read()
	if err != nil {
		return confFailure(err)
	}
	if !bytes.Equal(current, record.Original) {
		if !bytes.Equal(current, record.Applied) {
			return contract.Failure{Code: contract.ProtectionUnknown}
		}
		if err = ctx.Err(); err != nil {
			return failure(err)
		}
		if err = r.replace(record.Original, record.Mode); err != nil {
			return failure(err)
		}
	} else if err = syncDir(filepath.Dir(r.path)); err != nil {
		// An earlier restore may be visible but not durable: keep the record.
		return failure(err)
	}
	if err = r.ledger.Clear(ctx); err != nil {
		return failure(err)
	}
	return nil
}
func (*ResolvConf) ResolveUnderlay(context.Context, string) ([]netip.Addr, error) {
	return nil, contract.Failure{Code: contract.HostUnsupportedPlatform}
}
