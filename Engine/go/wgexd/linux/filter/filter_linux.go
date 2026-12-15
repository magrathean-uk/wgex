// SPDX-License-Identifier: MIT
//go:build linux

// Package filter implements the Linux nftables output and forward kill switch.
package filter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

const table = "wgex_filter"

var ownedComment = regexp.MustCompile(`^wgex-v1-[0-9a-f]{64}$`)
var ifname = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
var neighbourRules = []string{"ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit accept", "ip6 hoplimit 255 icmpv6 type nd-neighbor-advert accept", "ip6 hoplimit 255 icmpv6 type nd-router-solicit accept"}
var lan4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
var lan6 = []string{"fc00::/7", "fe80::/10"}

type runner interface {
	run(context.Context, []string, string) ([]byte, error)
}
type command struct{}

func (command) run(ctx context.Context, args []string, input string) ([]byte, error) {
	c := exec.CommandContext(ctx, "nft", args...)
	c.Stdin = strings.NewReader(input)
	return c.Output()
}

// Filter serialises operations within an instance. The service must be the sole
// writer of its reserved table; nft does not offer a compare-and-swap delete.
type Filter struct {
	mu  sync.Mutex
	nft runner
}

func New() *Filter { return &Filter{nft: command{}} }

var _ ports.Filter = (*Filter)(nil)

func failure(code contract.FailureCode) error { return contract.Failure{Code: code} }
func sys(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return failure(contract.PortTimedOut)
	}
	if ctx.Err() != nil {
		return failure(contract.Cancelled)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return failure(contract.HostUnsupportedPlatform)
	}
	return failure(contract.PortSystem)
}
func fingerprint(r ports.Resource) (string, error) {
	if r.ID == "" || r.Identity == "" || r.Fence.Owner == "" || r.Fence.ProfileID == "" || r.Fence.Generation == 0 {
		return "", failure(contract.PortNotOwned)
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", failure(contract.PortSystem)
	}
	h := sha256.Sum256(b)
	return "wgex-v1-" + hex.EncodeToString(h[:]), nil
}
func canonical(in ports.FilterIntent) (ports.FilterIntent, error) {
	if _, err := fingerprint(in.Resource); err != nil {
		return in, err
	}
	if in.TunnelInterface != "" && !ifname.MatchString(in.TunnelInterface) {
		return in, failure(contract.PortSystem)
	}
	endpoints := append([]netip.AddrPort(nil), in.Endpoints...)
	dns := append([]netip.Addr(nil), in.DNSServers...)
	for _, a := range endpoints {
		if !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() {
			return in, failure(contract.PortSystem)
		}
	}
	for _, a := range dns {
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
			return in, failure(contract.PortSystem)
		}
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].Compare(endpoints[j]) < 0 })
	sort.Slice(dns, func(i, j int) bool { return dns[i].Compare(dns[j]) < 0 })
	for i := 1; i < len(endpoints); i++ {
		if endpoints[i] == endpoints[i-1] {
			return in, failure(contract.PortSystem)
		}
	}
	for i := 1; i < len(dns); i++ {
		if dns[i] == dns[i-1] {
			return in, failure(contract.PortSystem)
		}
	}
	in.Endpoints = endpoints
	in.DNSServers = dns
	return in, nil
}
func family(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}
func rules(in ports.FilterIntent) []string {
	r := []string{`oifname "lo" accept`}
	r = append(r, neighbourRules...)
	if in.TunnelInterface != "" {
		r = append(r, fmt.Sprintf("oifname %q accept", in.TunnelInterface))
	}
	for _, e := range in.Endpoints {
		r = append(r, fmt.Sprintf("meta skuid 0 %s daddr %s udp dport %d accept comment \"wgex-endpoint\"", family(e.Addr()), e.Addr(), e.Port()))
	}
	for _, d := range in.DNSServers {
		for _, proto := range []string{"udp", "tcp"} {
			r = append(r, fmt.Sprintf("meta skuid 0 %s daddr %s %s dport 53 accept", family(d), d, proto))
		}
	}
	if in.AllowLAN {
		for _, p := range lan4 {
			r = append(r, "ip daddr "+p+" accept")
		}
		for _, p := range lan6 {
			r = append(r, "ip6 daddr "+p+" accept")
		}
	}
	return r
}
func render(in ports.FilterIntent) string {
	own, _ := fingerprint(in.Resource)
	policy := "accept"
	if in.Block {
		policy = "drop"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n\tcomment %q\n\tchain output {\n\t\ttype filter hook output priority filter; policy %s;\n", table, own, policy)
	for _, r := range rules(in) {
		fmt.Fprintf(&b, "\t\t%s\n", r)
	}
	b.WriteString("\t}\n\n\tchain forward {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook forward priority filter; policy %s;\n", policy)
	if in.TunnelInterface != "" {
		fmt.Fprintf(&b, "\t\toifname %q accept\n", in.TunnelInterface)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}
func (f *Filter) exists(ctx context.Context) (bool, error) {
	out, err := f.nft.run(ctx, []string{"-j", "list", "tables"}, "")
	if err != nil {
		return false, sys(ctx, err)
	}
	var v struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(out, &v) != nil {
		return false, failure(contract.ProtectionUnknown)
	}
	for _, obj := range v.NFTables {
		if raw, ok := obj["table"]; ok {
			var t struct{ Family, Name string }
			if json.Unmarshal(raw, &t) != nil {
				return false, failure(contract.ProtectionUnknown)
			}
			if t.Family == "inet" && t.Name == table {
				return true, nil
			}
		}
	}
	return false, nil
}

// tableComment reads only structured table metadata, independently of rule rendering.
func (f *Filter) tableComment(ctx context.Context) (string, error) {
	out, err := f.nft.run(ctx, []string{"-j", "list", "table", "inet", table}, "")
	if err != nil {
		return "", sys(ctx, err)
	}
	var listing struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(out, &listing) != nil {
		return "", failure(contract.ProtectionUnknown)
	}
	found := false
	comment := ""
	for _, obj := range listing.NFTables {
		if raw, ok := obj["table"]; ok {
			var t struct{ Family, Name, Comment string }
			if json.Unmarshal(raw, &t) != nil {
				return "", failure(contract.ProtectionUnknown)
			}
			if t.Family == "inet" && t.Name == table {
				if found {
					return "", failure(contract.ProtectionUnknown)
				}
				found = true
				comment = t.Comment
			}
		}
	}
	if !found {
		return "", failure(contract.ProtectionUnknown)
	}
	return comment, nil
}
func (f *Filter) read(ctx context.Context, resource ports.Resource, replacement bool) (ports.FilterIntent, error) {
	in := ports.FilterIntent{Resource: resource}
	own, err := fingerprint(resource)
	if err != nil {
		return in, err
	}
	exists, err := f.exists(ctx)
	if err != nil {
		return in, err
	}
	if !exists {
		return in, failure(contract.PortNotOwned)
	}
	out, err := f.nft.run(ctx, []string{"list", "table", "inet", table}, "")
	if err != nil {
		return in, sys(ctx, err)
	}
	text := string(out)
	if replacement {
		comment, e := f.tableComment(ctx)
		if e != nil {
			return in, e
		}
		if !ownedComment.MatchString(comment) {
			return in, failure(contract.PortNotOwned)
		}
		text = strings.Replace(text, "\tcomment \""+comment+"\"\n", "\tcomment \""+own+"\"\n", 1)
	}
	if !strings.Contains(text, "\tcomment \""+own+"\"\n") {
		return in, failure(contract.PortNotOwned)
	}
	lines := strings.Split(text, "\n")
	if len(lines) < 6 {
		return in, failure(contract.ProtectionUnknown)
	}
	if strings.Contains(lines[3], "policy drop;") {
		in.Block = true
	} else if !strings.Contains(lines[3], "policy accept;") {
		return in, failure(contract.ProtectionUnknown)
	}
	endpoints := map[netip.AddrPort]bool{}
	dns := map[netip.Addr]map[string]bool{}
	lan := false
	end := -1
	for i := 4; i < len(lines); i++ {
		if lines[i] == "\t}" {
			end = i
			break
		}
	}
	if end < 0 {
		return in, failure(contract.ProtectionUnknown)
	}
	for _, line := range lines[4:end] {
		s := strings.TrimSpace(line)
		if s == `oifname "lo" accept` || s == neighbourRules[0] || s == neighbourRules[1] || s == neighbourRules[2] {
			continue
		}
		parts := strings.Fields(s)
		// Socket-owner restrictions are mandatory on every explicit endpoint/DNS pass.
		if len(parts) >= 3 && parts[0] == "meta" && parts[1] == "skuid" && parts[2] == "0" {
			parts = parts[3:]
		}
		if len(parts) == 3 && parts[0] == "oifname" && parts[2] == "accept" {
			name, e := strconv.Unquote(parts[1])
			if e != nil || in.TunnelInterface != "" {
				return in, failure(contract.ProtectionUnknown)
			}
			in.TunnelInterface = name
			continue
		}
		if len(parts) == 4 && (parts[0] == "ip" || parts[0] == "ip6") && parts[1] == "daddr" && parts[3] == "accept" {
			lan = true
			continue
		}
		if (len(parts) == 7 || len(parts) == 9) && (parts[0] == "ip" || parts[0] == "ip6") && parts[1] == "daddr" && parts[4] == "dport" && parts[6] == "accept" {
			a, e := netip.ParseAddr(parts[2])
			p, e2 := strconv.ParseUint(parts[5], 10, 16)
			if e != nil || e2 != nil || family(a) != parts[0] {
				return in, failure(contract.ProtectionUnknown)
			}
			if len(parts) == 9 && parts[3] == "udp" && parts[7] == "comment" && parts[8] == `"wgex-endpoint"` {
				endpoints[netip.AddrPortFrom(a, uint16(p))] = true
			} else if len(parts) == 7 && p == 53 && (parts[3] == "udp" || parts[3] == "tcp") {
				if dns[a] == nil {
					dns[a] = map[string]bool{}
				}
				dns[a][parts[3]] = true

			} else {
				return in, failure(contract.ProtectionUnknown)
			}
			continue
		}
		return in, failure(contract.ProtectionUnknown)
	}
	for a, protocols := range dns {
		if !protocols["udp"] || !protocols["tcp"] {
			return in, failure(contract.ProtectionUnknown)
		}
		in.DNSServers = append(in.DNSServers, a)
	}
	for e := range endpoints {
		in.Endpoints = append(in.Endpoints, e)
	}
	in.AllowLAN = lan
	in, err = canonical(in)
	if err != nil || render(in) != text {
		return in, failure(contract.ProtectionUnknown)
	}
	return in, nil
}
func (f *Filter) Observe(ctx context.Context, r ports.Resource) (ports.FilterIntent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.read(ctx, r, false)
}
func (f *Filter) Apply(ctx context.Context, in ports.FilterIntent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	in, err := canonical(in)
	if err != nil {
		return err
	}
	exists, err := f.exists(ctx)
	if err != nil {
		return err
	}
	prefix := ""
	if exists {
		if _, err = f.read(ctx, in.Resource, true); err != nil {
			return err
		}
		prefix = "delete table inet " + table + "\n"
	}
	if _, err = f.nft.run(ctx, []string{"-f", "-"}, prefix+render(in)); err != nil {
		return sys(ctx, err)
	}
	got, err := f.read(ctx, in.Resource, false)
	if err != nil {
		return err
	}
	if render(got) != render(in) {
		return failure(contract.ProtectionUnknown)
	}
	return nil
}
func (f *Filter) Remove(ctx context.Context, r ports.Resource) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := fingerprint(r); err != nil {
		return err
	}
	exists, err := f.exists(ctx)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	comment, err := f.tableComment(ctx)
	if err != nil {
		return err
	}
	own, _ := fingerprint(r)
	if comment != own {
		return failure(contract.PortNotOwned)
	}
	if _, err = f.nft.run(ctx, []string{"-f", "-"}, "delete table inet "+table+"\n"); err != nil {
		return sys(ctx, err)
	}
	exists, err = f.exists(ctx)
	if err != nil {
		return err
	}
	if exists {
		return failure(contract.ProtectionUnknown)
	}
	return nil
}
