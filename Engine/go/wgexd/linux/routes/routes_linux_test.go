// SPDX-License-Identifier: MIT
//go:build linux

package routes

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"golang.org/x/sys/unix"
)

type memoryLedger struct {
	mu              sync.Mutex
	in              ports.RouteIntent
	table, priority uint32
	exists          bool
	saves           int
	indices         map[string]int
}

func (l *memoryLedger) Save(_ context.Context, in ports.RouteIntent, table, priority uint32, indices map[string]int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.exists {
		return errors.New("already reserved")
	}
	l.indices = indices
	l.in = in
	l.table = table
	l.priority = priority
	l.exists = true
	l.saves++
	return nil
}
func (l *memoryLedger) Load(_ context.Context, r ports.Resource) (ports.RouteIntent, uint32, uint32, map[string]int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.exists {
		return ports.RouteIntent{}, 0, 0, nil, ErrMissing
	}
	return l.in, l.table, l.priority, l.indices, nil
}
func (l *memoryLedger) Delete(_ context.Context, r ports.Resource) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.exists = false
	return nil
}
func fixture() ports.RouteIntent {
	return ports.RouteIntent{Resource: ports.Resource{Fence: ports.Fence{Owner: "user", ProfileID: "profile", Generation: 1}, ID: "routes", Identity: "test"}, EndpointPins: []ports.Route{{Destination: netip.MustParsePrefix("192.0.2.11/32"), Interface: "lo"}, {Destination: netip.MustParsePrefix("2001:db8::11/128"), Interface: "lo"}}, TunnelRoutes: []ports.Route{{Destination: netip.MustParsePrefix("0.0.0.0/0"), Interface: "lo"}, {Destination: netip.MustParsePrefix("10.99.0.0/16"), Interface: "lo"}, {Destination: netip.MustParsePrefix("::/0"), Interface: "lo"}, {Destination: netip.MustParsePrefix("2001:db8:1234::/48"), Interface: "lo"}}}
}
func TestPlanFixtures(t *testing.T) {
	in := fixture()
	if len(in.EndpointPins) == 0 || len(in.TunnelRoutes) == 0 {
		t.Fatal("empty fixture")
	}
	if err := validate(in); err != nil {
		t.Fatal(err)
	}
	if len(families(in)) != 2 {
		t.Fatal("both families required")
	}
	for _, r := range append(in.EndpointPins, in.TunnelRoutes...) {
		b, err := routeBody(r, 10001)
		if err != nil {
			t.Fatal(err)
		}
		if tableOf(b, attrs(b[12:]), 15) != 10001 {
			t.Fatal("table missing")
		}
	}
	in.EndpointPins[0].Destination = netip.MustParsePrefix("192.0.2.0/24")
	if validate(in) == nil {
		t.Fatal("non-host endpoint accepted")
	}
}

// message is one netlink message that answers the request.
func message(typ, flags uint16, data []byte) syscall.NetlinkMessage {
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: typ, Flags: flags, Seq: 1}, Data: data}
}

func status(code int32) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(code)) }

// done is the end of a dump with its completion status.
func done(code int32) syscall.NetlinkMessage {
	return message(unix.NLMSG_DONE, unix.NLM_F_MULTI, status(code))
}

func TestDumpCompletionStatus(t *testing.T) {
	row := message(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, []byte("row"))
	cut := message(unix.NLMSG_DONE, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, make([]byte, 4))
	for name, test := range map[string]struct {
		end  syscall.NetlinkMessage
		want error // nil for a complete dump, errAny for one that has no errno
	}{
		"complete":      {done(0), nil},
		"out of memory": {done(-int32(unix.ENOMEM)), unix.ENOMEM},
		"short status":  {message(unix.NLMSG_DONE, unix.NLM_F_MULTI, []byte{0, 0}), errAny},
		"no status":     {message(unix.NLMSG_DONE, unix.NLM_F_MULTI, nil), errAny},
		"interrupted":   {cut, errAny},
		"refused":       {message(unix.NLMSG_ERROR, 0, status(-int32(unix.EPERM))), unix.EPERM},
	} {
		for _, rows := range []int{0, 2} {
			var got reply
			for range rows {
				if finished, err := got.take([]syscall.NetlinkMessage{row}); finished || err != nil {
					t.Fatalf("%s: a row ended the reply: %v %v", name, finished, err)
				}
			}
			finished, err := got.take([]syscall.NetlinkMessage{test.end})
			switch {
			case test.want == nil:
				if !finished || err != nil || len(got.rows) != rows {
					t.Errorf("%s after %d rows: %v %v with %d rows", name, rows, finished, err, len(got.rows))
				}
			case finished || err == nil || (test.want != errAny && !errors.Is(err, test.want)):
				t.Errorf("%s after %d rows: %v %v, want %v", name, rows, finished, err, test.want)
			}
		}
	}
}

var errAny = errors.New("any error")

func TestFailedDumpDuringRemovalKeepsTheLedger(t *testing.T) {
	ctx := context.Background()
	for _, failing := range []uint16{unix.RTM_GETRULE, unix.RTM_GETROUTE} {
		for _, code := range []int32{0, -int32(unix.ENOMEM)} {
			in := fixture()
			l := &memoryLedger{in: in, table: 42900, priority: 12900, exists: true}
			a, err := New(l, 42900, 12900)
			if err != nil {
				t.Fatal(err)
			}
			a.request = func(_ context.Context, typ, _ uint16, _ []byte) ([][]byte, error) {
				end := done(0)
				if typ == failing {
					end = done(code)
				}
				var got reply
				if _, err := got.take([]syscall.NetlinkMessage{end}); err != nil {
					return nil, err
				}
				return got.rows, nil
			}
			err = a.Remove(ctx, in.Resource)
			if failed := code != 0; l.exists != failed || failed != errors.Is(err, unix.ENOMEM) {
				t.Errorf("request %d ending with %d: %v, ledger kept: %v", failing, code, err, l.exists)
			}
		}
	}
}

func TestAKernelWithoutIPv6HasNoIPv6Rows(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		family byte
		code   int32
		want   error
	}{
		"no IPv6":            {unix.AF_INET6, -int32(unix.EAFNOSUPPORT), nil},
		"another failure":    {unix.AF_INET6, -int32(unix.ENOMEM), unix.ENOMEM},
		"the same over IPv4": {unix.AF_INET, -int32(unix.EAFNOSUPPORT), unix.EAFNOSUPPORT},
	} {
		in := fixture()
		l := &memoryLedger{in: in, table: 42900, priority: 12900, exists: true}
		a, err := New(l, 42900, 12900)
		if err != nil {
			t.Fatal(err)
		}
		a.request = func(_ context.Context, _, _ uint16, body []byte) ([][]byte, error) {
			end := done(0)
			if body[0] == test.family {
				end = done(test.code)
			}
			var got reply
			if _, err := got.take([]syscall.NetlinkMessage{end}); err != nil {
				return nil, err
			}
			return got.rows, nil
		}
		if err := a.empty(ctx); !errors.Is(err, test.want) {
			t.Errorf("%s: empty: %v, want %v", name, err, test.want)
		}
		// A reservation made while the kernel still had IPv6 can be released.
		if err := a.Remove(ctx, in.Resource); !errors.Is(err, test.want) || l.exists != (test.want != nil) {
			t.Errorf("%s: remove: %v, ledger kept: %v", name, err, l.exists)
		}
	}
}

func TestRouteKernel(t *testing.T) {
	if os.Getenv("WGEX_ROUTE_PRIVILEGED") != "1" {
		t.Skip("privileged container only")
	}
	ctx := context.Background()
	l := &memoryLedger{}
	a, err := New(l, 42900, 12900)
	if err != nil {
		t.Fatal(err)
	}
	in := fixture()
	defer func() {
		if err := a.Remove(ctx, in.Resource); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	if err = a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	if l.saves != 1 {
		t.Fatal("intent was not saved")
	}
	if err = a.Apply(ctx, in); err != nil {
		t.Fatalf("idempotent apply: %v", err)
	}
	if _, err = a.Observe(ctx, in.Resource); err != nil {
		t.Fatalf("readback: %v", err)
	}
	other := in.Resource
	other.Fence.Generation = contract.Generation(2)
	if _, err = a.Observe(ctx, other); err == nil {
		t.Fatal("foreign generation observed")
	}
	if err = a.Remove(ctx, other); err == nil {
		t.Fatal("foreign generation removed")
	}
	if err = a.Remove(ctx, in.Resource); err != nil {
		t.Fatal(err)
	}
	if err = a.empty(ctx); err != nil {
		t.Fatalf("cleanup readback: %v", err)
	}
}

func TestCleanupAfterLinkLoss(t *testing.T) {
	if os.Getenv("WGEX_ROUTE_PRIVILEGED") != "1" {
		t.Skip("privileged container only")
	}
	ctx := context.Background()
	for _, lost := range []string{"tunnel", "underlay"} {
		t.Run(lost, func(t *testing.T) {
			link := "wgextest0"
			ip := func(args ...string) {
				t.Helper()
				if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
					t.Fatalf("ip %v: %v: %s", args, err, out)
				}
			}
			ip("link", "add", link, "type", "dummy")
			defer exec.Command("ip", "link", "del", link).Run()
			ip("link", "set", link, "up")
			l := &memoryLedger{}
			a, err := New(l, 42901, 12901)
			if err != nil {
				t.Fatal(err)
			}
			in := fixture()
			if lost == "tunnel" {
				for i := range in.TunnelRoutes {
					in.TunnelRoutes[i].Interface = link
				}
			} else {
				for i := range in.EndpointPins {
					in.EndpointPins[i].Interface = link
				}
			}
			defer func() {
				if err := a.Remove(ctx, in.Resource); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}()
			if err = a.Apply(ctx, in); err != nil {
				t.Fatal(err)
			}
			ip("link", "del", link)
			if _, err = a.Observe(ctx, in.Resource); !errors.Is(err, contract.Failure{Code: contract.ProtectionUnknown}) {
				t.Fatalf("observation after link loss: %v", err)
			}
			// Recreate the same name with a different index, as after a replug.
			ip("link", "add", link, "type", "dummy")
			if err = a.Apply(ctx, in); err == nil {
				t.Fatal("apply accepted a replaced link")
			}
			if err = a.Remove(ctx, in.Resource); err != nil {
				t.Fatalf("remove after link loss: %v", err)
			}
			if err = a.empty(ctx); err != nil {
				t.Fatalf("reserved table or priority not empty: %v", err)
			}
			next := fixture()
			next.Resource.Fence.Generation++
			if err = a.Apply(ctx, next); err != nil {
				t.Fatalf("next generation: %v", err)
			}
			if err = a.Remove(ctx, next.Resource); err != nil {
				t.Fatal(err)
			}
		})
	}
}
