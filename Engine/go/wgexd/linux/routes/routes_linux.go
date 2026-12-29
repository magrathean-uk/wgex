// SPDX-License-Identifier: MIT
//go:build linux

// Package routes implements the Linux route port. A caller must reserve an
// otherwise unused table and rule priority exclusively for this adapter.
package routes

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"golang.org/x/sys/unix"
)

// Ledger must durably and atomically reserve the table and priority, and save
// the complete intent before returning. Load must distinguish missing entries.
// The reservation must survive crashes and must not be shared with another
// resource or an external route manager. Delete releases it after cleanup.
type Ledger interface {
	Save(context.Context, ports.RouteIntent, uint32, uint32, map[string]int) error
	Load(context.Context, ports.Resource) (ports.RouteIntent, uint32, uint32, map[string]int, error)
	Delete(context.Context, ports.Resource) error
}

// ErrMissing indicates a resource absent from the ledger.
var ErrMissing = errors.New("route ledger entry missing")

const protocol = 186
const ruleActionToTable = 1

type Adapter struct {
	ledger          Ledger
	table, priority uint32
	mu              sync.Mutex
	// request asks the kernel; a test puts its own replies here.
	request func(ctx context.Context, typ, flags uint16, body []byte) ([][]byte, error)
}

var _ ports.Routes = (*Adapter)(nil)

func New(ledger Ledger, table, priority uint32) (*Adapter, error) {
	if ledger == nil || table == 0 || table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_LOCAL || table == unix.RT_TABLE_DEFAULT || priority == 0 {
		return nil, errors.New("routes: exclusive table and priority required")
	}
	return &Adapter{ledger: ledger, table: table, priority: priority, request: request}, nil
}
func failure(code contract.FailureCode) error { return contract.Failure{Code: code} }
func validResource(r ports.Resource) bool {
	return r.ID != "" && r.Identity != "" && r.Fence.Owner != "" && r.Fence.ProfileID != "" && r.Fence.Generation != 0
}
func validate(in ports.RouteIntent) error {
	if !validResource(in.Resource) || len(in.EndpointPins) == 0 || len(in.TunnelRoutes) == 0 {
		return errors.New("routes: resource, endpoint pins and tunnel routes required")
	}
	seen := map[netip.Prefix]bool{}
	for i, group := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
		for _, r := range group {
			p := r.Destination
			if !p.IsValid() || p != p.Masked() || r.Interface == "" || (r.Gateway.IsValid() && (r.Gateway.Is4() != p.Addr().Is4() || r.Gateway.Zone() != "")) || (i == 0 && p.Bits() != p.Addr().BitLen()) || seen[p] {
				return errors.New("routes: invalid or duplicate route")
			}
			seen[p] = true
		}
	}
	return nil
}
func same(a, b ports.RouteIntent) bool { return reflect.DeepEqual(a, b) }
func (a *Adapter) load(ctx context.Context, r ports.Resource, checkInterfaces bool) (ports.RouteIntent, error) {
	in, t, p, indices, err := a.ledger.Load(ctx, r)
	if err != nil {
		return in, err
	}
	if in.Resource != r || t != a.table || p != a.priority || validate(in) != nil {
		return in, failure(contract.PortNotOwned)
	}
	if checkInterfaces {
		current, err := interfaceIndices(in)
		if err != nil || !reflect.DeepEqual(indices, current) {
			return in, failure(contract.ProtectionUnknown)
		}
	}
	return in, nil
}
func interfaceIndices(in ports.RouteIntent) (map[string]int, error) {
	result := map[string]int{}
	for _, group := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
		for _, r := range group {
			iface, err := net.InterfaceByName(r.Interface)
			if err != nil {
				return nil, err
			}
			result[r.Interface] = iface.Index
		}
	}
	return result, nil
}
func (a *Adapter) Apply(ctx context.Context, in ports.RouteIntent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validate(in); err != nil {
		return err
	}
	old, err := a.load(ctx, in.Resource, true)
	if err == nil {
		if !same(old, in) {
			return failure(contract.PortNotOwned)
		}
	} else if errors.Is(err, ErrMissing) {
		// Claim only an empty table and an unused priority before persisting intent.
		if err = a.empty(ctx); err != nil {
			return err
		}
		indices, e := interfaceIndices(in)
		if e != nil {
			return e
		}
		if err = a.ledger.Save(ctx, in, a.table, a.priority, indices); err != nil {
			return err
		}
	} else {
		if errors.Is(err, contract.Failure{Code: contract.ProtectionUnknown}) {
			return failure(contract.PortNotOwned)
		}
		return err
	}
	// No replacement: a conflicting entry is never overwritten. Endpoint routes
	// precede tunnel routes, and rules become active only after all routes exist.
	for _, group := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
		for _, r := range group {
			if err = a.ensureRoute(ctx, r); err != nil {
				return err
			}
		}
	}
	for _, f := range families(in) {
		if err = a.ensureRule(ctx, f); err != nil {
			return err
		}
	}
	_, err = a.observe(ctx, in)
	return err
}
func (a *Adapter) Observe(ctx context.Context, r ports.Resource) (ports.RouteIntent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	in, err := a.load(ctx, r, true)
	if err != nil {
		return ports.RouteIntent{}, err
	}
	return a.observe(ctx, in)
}
func (a *Adapter) observe(ctx context.Context, in ports.RouteIntent) (ports.RouteIntent, error) {
	for _, g := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
		for _, r := range g {
			ok, err := a.hasRoute(ctx, r)
			if err != nil {
				return ports.RouteIntent{}, err
			}
			if !ok {
				return ports.RouteIntent{}, failure(contract.ProtectionUnknown)
			}
		}
	}
	for _, f := range families(in) {
		ok, err := a.hasRule(ctx, f)
		if err != nil {
			return ports.RouteIntent{}, err
		}
		if !ok {
			return ports.RouteIntent{}, failure(contract.ProtectionUnknown)
		}
	}
	if err := a.audit(ctx, in); err != nil {
		return ports.RouteIntent{}, err
	}
	return in, nil
}
func (a *Adapter) audit(ctx context.Context, in ports.RouteIntent) error {
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		expected := 0
		for _, group := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
			for _, route := range group {
				if (family == unix.AF_INET) == route.Destination.Addr().Is4() {
					expected++
				}
			}
		}
		routes, err := a.dump(ctx, unix.RTM_GETROUTE, family)
		if err != nil {
			return err
		}
		count := 0
		for _, m := range routes {
			if len(m) >= 12 && tableOf(m, attrs(m[12:]), unix.RTA_TABLE) == a.table {
				count++
			}
		}
		if count != expected {
			return failure(contract.ProtectionUnknown)
		}
		rules, err := a.dump(ctx, unix.RTM_GETRULE, family)
		if err != nil {
			return err
		}
		count = 0
		for _, m := range rules {
			if len(m) < 12 {
				continue
			}
			at := attrs(m[12:])
			if get32(at[unix.FRA_PRIORITY]) == a.priority || tableOf(m, at, unix.FRA_TABLE) == a.table {
				count++
			}
		}
		if (expected == 0 && count != 0) || (expected > 0 && count != 1) {
			return failure(contract.ProtectionUnknown)
		}
	}
	return nil
}
func (a *Adapter) Remove(ctx context.Context, r ports.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	in, err := a.load(ctx, r, false)
	if errors.Is(err, ErrMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	// Withdraw lookup first. Remove only exact ledger entries bearing our protocol.
	for _, f := range families(in) {
		ok, e := a.hasRule(ctx, f)
		if e != nil {
			return e
		}
		if ok {
			if e = a.change(ctx, unix.RTM_DELRULE, ruleBody(f, a.table, a.priority), 0); e != nil && !alreadyAbsent(e) {
				return e
			}
		}
	}
	// Find surviving routes by their reserved table, protocol and ledger
	// destination. Their recorded interface may have vanished or been replaced.
	for _, f := range families(in) {
		messages, e := a.dump(ctx, unix.RTM_GETROUTE, f)
		if e != nil {
			return e
		}
		for _, m := range messages {
			if len(m) < 12 || m[5] != protocol {
				continue
			}
			at := attrs(m[12:])
			if tableOf(m, at, unix.RTA_TABLE) != a.table {
				continue
			}
			matched := false
			for _, group := range [][]ports.Route{in.TunnelRoutes, in.EndpointPins} {
				for _, route := range group {
					p := route.Destination
					if (f == unix.AF_INET) != p.Addr().Is4() || int(m[1]) != p.Bits() {
						continue
					}
					var dst []byte
					if p.Bits() > 0 {
						dst = p.Addr().AsSlice()
					}
					if reflect.DeepEqual(at[unix.RTA_DST], dst) {
						matched = true
					}
				}
			}
			if !matched {
				continue
			}
			// Use the current kernel attributes, not a name lookup, to identify
			// the exact surviving entry when issuing the deletion.
			body := append([]byte(nil), m[:12]...)
			for _, key := range []uint16{unix.RTA_DST, unix.RTA_GATEWAY, unix.RTA_OIF, unix.RTA_PRIORITY, unix.RTA_TABLE} {
				if v, ok := at[key]; ok {
					body = attr(body, key, v)
				}
			}
			if e = a.change(ctx, unix.RTM_DELROUTE, body, 0); e != nil && !alreadyAbsent(e) {
				return e
			}
		}
	}
	return a.ledger.Delete(ctx, r)
}
func alreadyAbsent(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV)
}
func families(in ports.RouteIntent) []byte {
	var v4, v6 bool
	for _, g := range [][]ports.Route{in.EndpointPins, in.TunnelRoutes} {
		for _, r := range g {
			if r.Destination.Addr().Is4() {
				v4 = true
			} else {
				v6 = true
			}
		}
	}
	var out []byte
	if v4 {
		out = append(out, unix.AF_INET)
	}
	if v6 {
		out = append(out, unix.AF_INET6)
	}
	return out
}
func attr(b []byte, t uint16, v []byte) []byte {
	n := 4 + len(v)
	start := len(b)
	b = append(b, make([]byte, (n+3)&^3)...)
	binary.NativeEndian.PutUint16(b[start:], uint16(n))
	binary.NativeEndian.PutUint16(b[start+2:], t)
	copy(b[start+4:], v)
	return b
}
func u32(v uint32) []byte { b := make([]byte, 4); binary.NativeEndian.PutUint32(b, v); return b }
func routeBody(r ports.Route, table uint32) ([]byte, error) {
	iface, err := net.InterfaceByName(r.Interface)
	if err != nil {
		return nil, err
	}
	p := r.Destination
	b := make([]byte, 12)
	if p.Addr().Is4() {
		b[0] = unix.AF_INET
	} else {
		b[0] = unix.AF_INET6
	}
	b[1] = byte(p.Bits())
	b[4] = unix.RT_TABLE_UNSPEC
	b[5] = protocol
	b[6] = unix.RT_SCOPE_LINK
	if r.Gateway.IsValid() || !p.Addr().Is4() {
		b[6] = unix.RT_SCOPE_UNIVERSE
	}
	b[7] = unix.RTN_UNICAST
	if p.Bits() > 0 {
		b = attr(b, unix.RTA_DST, p.Addr().AsSlice())
	}
	if r.Gateway.IsValid() {
		b = attr(b, unix.RTA_GATEWAY, r.Gateway.AsSlice())
	}
	b = attr(b, unix.RTA_OIF, u32(uint32(iface.Index)))
	b = attr(b, unix.RTA_TABLE, u32(table))
	return b, nil
}
func ruleBody(f byte, table, priority uint32) []byte {
	b := make([]byte, 12)
	b[0] = f
	b[7] = ruleActionToTable
	b = attr(b, unix.FRA_TABLE, u32(table))
	b = attr(b, unix.FRA_PRIORITY, u32(priority))
	b = attr(b, unix.FRA_PROTOCOL, []byte{protocol})
	return b
}
func attrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		out[binary.NativeEndian.Uint16(b[2:])&0x3fff] = b[4:n]
		step := (n + 3) &^ 3
		if step > len(b) {
			break
		}
		b = b[step:]
	}
	return out
}
func get32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.NativeEndian.Uint32(b)
}
func tableOf(b []byte, as map[uint16][]byte, key uint16) uint32 {
	if v := get32(as[key]); v != 0 {
		return v
	}
	return uint32(b[4])
}
func (a *Adapter) empty(ctx context.Context) error {
	for _, f := range []byte{unix.AF_INET, unix.AF_INET6} {
		rs, err := a.dump(ctx, unix.RTM_GETROUTE, f)
		if err != nil {
			return err
		}
		for _, m := range rs {
			if len(m) < 12 {
				continue
			}
			if tableOf(m, attrs(m[12:]), unix.RTA_TABLE) == a.table {
				return failure(contract.PortNotOwned)
			}
		}
		rules, err := a.dump(ctx, unix.RTM_GETRULE, f)
		if err != nil {
			return err
		}
		for _, m := range rules {
			if len(m) >= 12 && (get32(attrs(m[12:])[unix.FRA_PRIORITY]) == a.priority || tableOf(m, attrs(m[12:]), unix.FRA_TABLE) == a.table) {
				return failure(contract.PortNotOwned)
			}
		}
	}
	return nil
}
func (a *Adapter) hasRoute(ctx context.Context, r ports.Route) (bool, error) {
	want, err := routeBody(r, a.table)
	if err != nil {
		return false, err
	}
	wa := attrs(want[12:])
	ms, err := a.dump(ctx, unix.RTM_GETROUTE, want[0])
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		if len(m) < 12 {
			continue
		}
		ma := attrs(m[12:])
		metric := uint32(0)
		if want[0] == unix.AF_INET6 {
			metric = 1024
		}
		if get32(ma[unix.RTA_PRIORITY]) != metric || len(ma[unix.RTA_MULTIPATH]) != 0 || len(ma[unix.RTA_VIA]) != 0 {
			continue
		}
		if m[0] == want[0] && m[1] == want[1] && m[5] == protocol && m[6] == want[6] && m[7] == unix.RTN_UNICAST && tableOf(m, ma, unix.RTA_TABLE) == a.table && reflect.DeepEqual(ma[unix.RTA_DST], wa[unix.RTA_DST]) && reflect.DeepEqual(ma[unix.RTA_GATEWAY], wa[unix.RTA_GATEWAY]) && get32(ma[unix.RTA_OIF]) == get32(wa[unix.RTA_OIF]) {
			return true, nil
		}
	}
	return false, nil
}
func (a *Adapter) hasRule(ctx context.Context, f byte) (bool, error) {
	ms, err := a.dump(ctx, unix.RTM_GETRULE, f)
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		if len(m) < 12 {
			continue
		}
		at := attrs(m[12:])
		if m[0] == f && m[1] == 0 && m[2] == 0 && m[3] == 0 && get32(m[8:]) == 0 && len(at[unix.FRA_FWMARK]) == 0 && len(at[unix.FRA_FWMASK]) == 0 && len(at[unix.FRA_IIFNAME]) == 0 && len(at[unix.FRA_OIFNAME]) == 0 && len(at[unix.FRA_UID_RANGE]) == 0 && len(at[unix.FRA_IP_PROTO]) == 0 && len(at[unix.FRA_SPORT_RANGE]) == 0 && len(at[unix.FRA_DPORT_RANGE]) == 0 && m[7] == ruleActionToTable && tableOf(m, at, unix.FRA_TABLE) == a.table && get32(at[unix.FRA_PRIORITY]) == a.priority && len(at[unix.FRA_PROTOCOL]) == 1 && at[unix.FRA_PROTOCOL][0] == protocol {
			return true, nil
		}
	}
	return false, nil
}
func (a *Adapter) ensureRoute(ctx context.Context, r ports.Route) error {
	ok, err := a.hasRoute(ctx, r)
	if err != nil || ok {
		return err
	}
	b, err := routeBody(r, a.table)
	if err != nil {
		return err
	}
	return a.change(ctx, unix.RTM_NEWROUTE, b, unix.NLM_F_CREATE|unix.NLM_F_EXCL)
}
func (a *Adapter) ensureRule(ctx context.Context, f byte) error {
	ok, err := a.hasRule(ctx, f)
	if err != nil || ok {
		return err
	}
	return a.change(ctx, unix.RTM_NEWRULE, ruleBody(f, a.table, a.priority), unix.NLM_F_CREATE|unix.NLM_F_EXCL)
}
func (a *Adapter) change(ctx context.Context, typ uint16, body []byte, flags uint16) error {
	_, err := a.request(ctx, typ, unix.NLM_F_ACK|flags, body)
	return err
}
func (a *Adapter) dump(ctx context.Context, typ uint16, f byte) ([][]byte, error) {
	b := make([]byte, 12)
	b[0] = f
	rows, err := a.request(ctx, typ, unix.NLM_F_DUMP, b)
	// A kernel without IPv6 answers so. It has no IPv6 routes or rules to list; every other failure stays one.
	if f == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
		return nil, nil
	}
	return rows, err
}
func request(ctx context.Context, typ, flags uint16, body []byte) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	b := make([]byte, 16+len(body))
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags|unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:], 1)
	copy(b[16:], body)
	if err = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var got reply
	buf := make([]byte, 1<<20)
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		n, _, fl, from, e := unix.Recvmsg(fd, buf, nil, 0)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return nil, e
		}
		if fl&unix.MSG_TRUNC != 0 {
			return nil, errors.New("routes: truncated netlink response")
		}
		sa, ok := from.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			return nil, errors.New("routes: non-kernel response")
		}
		msgs, e := syscall.ParseNetlinkMessage(buf[:n])
		if e != nil {
			return nil, e
		}
		if done, e := got.take(msgs); e != nil {
			return nil, e
		} else if done {
			return got.rows, nil
		}
	}
}

// reply collects what the kernel answers to one request.
type reply struct{ rows [][]byte }

// take reads one batch of messages and says whether the reply is complete. After an error the rows are not the whole answer.
func (r *reply) take(msgs []syscall.NetlinkMessage) (bool, error) {
	for _, m := range msgs {
		if m.Header.Seq != 1 {
			continue
		}
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, errors.New("routes: interrupted dump")
		}
		switch m.Header.Type {
		case unix.NLMSG_DONE, unix.NLMSG_ERROR:
			// Both carry a status: a dump that fails after its first part ends in NLMSG_DONE with a negative one.
			if len(m.Data) < 4 {
				return false, errors.New("routes: short netlink status")
			}
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return false, fmt.Errorf("rtnetlink: %w", syscall.Errno(-code))
			}
			return true, nil
		default:
			r.rows = append(r.rows, append([]byte(nil), m.Data...))
		}
	}
	return false, nil
}
