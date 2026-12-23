// SPDX-License-Identifier: MIT
//go:build linux

package filter

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

func fixture() ports.FilterIntent {
	return ports.FilterIntent{Resource: ports.Resource{ID: "filter-1", Identity: "identity-1", Fence: ports.Fence{Owner: "uid:1000", ProfileID: "profile-1", Generation: 7}}, Block: true, TunnelInterface: "wg0", Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.5:51820"), netip.MustParseAddrPort("10.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::1]:51820")}, DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("2001:db8::53")}}
}

type fake struct {
	state   string
	fail    string
	calls   []string
	batches []string
}

func (f *fake) run(_ context.Context, args []string, input string) ([]byte, error) {
	key := strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if key == f.fail {
		return nil, errors.New("fixture failure")
	}
	switch key {
	case "-j list tables":
		if f.state == "" {
			return []byte(`{"nftables":[]}`), nil
		}
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"wgex_filter"}}]}`), nil
	case "-j list table inet wgex_filter":
		var comment string
		for _, line := range strings.Split(f.state, "\n") {
			if strings.HasPrefix(line, "\tcomment ") {
				_ = json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "\tcomment "))), &comment)
				break
			}
		}
		b, _ := json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]string{"family": "inet", "name": table, "comment": comment}}}})
		return b, nil
	case "list table inet wgex_filter":
		return []byte(f.state), nil
	case "-f -":
		f.batches = append(f.batches, input)
		if strings.HasPrefix(input, "delete table inet wgex_filter\n") {
			input = strings.TrimPrefix(input, "delete table inet wgex_filter\n")
		}
		f.state = input
		return nil, nil
	}
	panic(key)
}
func code(t *testing.T, err error, want contract.FailureCode) {
	t.Helper()
	var got contract.Failure
	if !errors.As(err, &got) || got.Code != want {
		t.Fatalf("error %v, want %d", err, want)
	}
}
func TestFixtures(t *testing.T) {
	in := fixture()
	if len(in.Endpoints) == 0 || len(in.DNSServers) == 0 {
		t.Fatal("empty fixtures")
	}
	f := &fake{}
	a := &Filter{nft: f}
	ctx := context.Background()
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, err := a.Observe(ctx, in.Resource)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := canonical(in)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	old := f.state
	f.fail = "-f -"
	in.DNSServers = nil
	code(t, a.Apply(ctx, in), contract.PortSystem)
	if f.state != old {
		t.Fatal("failed transaction changed policy")
	}
	f.fail = ""
	foreign := in.Resource
	foreign.Fence.Generation++
	code(t, a.Remove(ctx, foreign), contract.PortNotOwned)
	if f.state != old {
		t.Fatal("removed foreign table")
	}
	f.state = strings.Replace(old, "policy drop", "policy accept", 1)
	observed, err := a.Observe(ctx, in.Resource)
	if err == nil || observed.Block {
		t.Fatalf("inconsistent policies were accepted: %v", err)
	}
}
func TestTamperAndRemove(t *testing.T) {
	in := fixture()
	f := &fake{}
	a := &Filter{nft: f}
	ctx := context.Background()
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	original := f.state
	f.state = strings.Replace(original, "udp dport 51820 accept", "udp dport 51820 drop", 1)
	_, err := a.Observe(ctx, in.Resource)
	code(t, err, contract.ProtectionUnknown)
	if err := a.Remove(ctx, in.Resource); err != nil {
		t.Fatal(err)
	}
	if err := a.Remove(ctx, in.Resource); err != nil {
		t.Fatal(err)
	}
}
func TestValidationAndConcurrentCalls(t *testing.T) {
	in := fixture()
	f := &fake{}
	a := &Filter{nft: f}
	ctx := context.Background()
	bad := in
	bad.TunnelInterface = "wg0\"; drop"
	code(t, a.Apply(ctx, bad), contract.PortSystem)
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Observe(ctx, in.Resource); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
func TestRealRuleset(t *testing.T) {
	if os.Getenv("WGEX_NFT_INTEGRATION") != "1" {
		t.Skip("requires disposable privileged Linux container")
	}
	ctx := context.Background()
	in := fixture()
	if len(in.Endpoints) == 0 || len(in.DNSServers) == 0 {
		t.Fatal("empty fixtures")
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, "nft", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v: %s", args, err, out)
		}
		return out
	}
	run("add", "table", "inet", "wgex_l05_unrelated")
	t.Cleanup(func() {
		exec.CommandContext(ctx, "nft", "delete", "table", "inet", "wgex_l05_unrelated").Run()
		exec.CommandContext(ctx, "nft", "delete", "table", "inet", table).Run()
	})
	a := New()
	if err := a.Apply(ctx, in); err != nil {
		t.Fatalf("apply: %v; rules: %s", err, run("list", "table", "inet", table))
	}
	got, err := a.Observe(ctx, in.Resource)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := canonical(in)
	if !reflect.DeepEqual(got, want) {
		x, _ := json.Marshal(got)
		t.Fatalf("unexpected readback: %s", x)
	}
	badBatch := exec.CommandContext(ctx, "nft", "-f", "-")
	badBatch.Stdin = strings.NewReader("delete table inet wgex_filter\ninvalid nft syntax\n")
	if err := badBatch.Run(); err == nil {
		t.Fatal("invalid transaction succeeded")
	}
	if got, err := a.Observe(ctx, in.Resource); err != nil || !got.Block {
		t.Fatalf("failed transaction did not retain block: %v", err)
	}
	in.DNSServers = nil
	previous := in.Resource
	in.Resource.Fence.Generation++
	if err = a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	code(t, a.Remove(ctx, previous), contract.PortNotOwned)
	if got, err := a.Observe(ctx, in.Resource); err != nil || !got.Block {
		t.Fatalf("handover lost block: %v", err)
	}
	if err = a.Remove(ctx, in.Resource); err != nil {
		t.Fatal(err)
	}
	run("list", "table", "inet", "wgex_l05_unrelated")
}

func TestGenerationHandoverIsOneTransaction(t *testing.T) {
	ctx := context.Background()
	in := fixture()
	f := &fake{}
	a := &Filter{nft: f}
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	previous := in.Resource
	in.Resource.Fence.Generation++
	in.DNSServers = nil
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	if len(f.batches) != 2 || !strings.HasPrefix(f.batches[1], "delete table inet wgex_filter\n") || !strings.Contains(f.batches[1], "policy drop;") {
		t.Fatalf("handover was not one blocking transaction: %#v", f.batches)
	}
	code(t, a.Remove(ctx, previous), contract.PortNotOwned)
	if got, err := a.Observe(ctx, in.Resource); err != nil || !got.Block {
		t.Fatalf("replacement not blocked: %v", err)
	}
}
func TestExceptionsRequireRootSocket(t *testing.T) {
	for _, rule := range rules(fixture()) {
		if strings.Contains(rule, "dport") && !strings.HasPrefix(rule, "meta skuid 0 ") {
			t.Fatalf("unrestricted exception: %s", rule)
		}
	}
}
func TestBlockHasNoPassForPrivateRanges(t *testing.T) {
	in := fixture()
	f := &fake{}
	a := &Filter{nft: f}
	ctx := context.Background()
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(f.state, "\n") {
		if strings.Contains(line, " daddr ") && !strings.Contains(line, " dport ") {
			t.Fatalf("destination pass without a port: %s", line)
		}
	}
	// A table that carries such a pass is not a valid block on readback.
	f.state = strings.Replace(f.state, "\t\toifname \"wg0\" accept\n", "\t\toifname \"wg0\" accept\n\t\tip daddr 192.168.0.0/16 accept\n", 1)
	_, err := a.Observe(ctx, in.Resource)
	code(t, err, contract.ProtectionUnknown)
}
func TestForwardHookBlocksUnderlay(t *testing.T) {
	s := render(fixture())
	if !strings.Contains(s, "chain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\toifname \"wg0\" accept\n\t\tiifname \"wg0\" ct state established,related accept\n\t}") {
		t.Fatalf("forward policy missing: %s", s)
	}
}
func TestRemoveOwnedNoncanonicalTable(t *testing.T) {
	ctx := context.Background()
	in := fixture()
	f := &fake{}
	a := &Filter{nft: f}
	if err := a.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	f.state = strings.Replace(f.state, "policy drop;", "policy drop; # variant", 1)
	_, err := a.Observe(ctx, in.Resource)
	code(t, err, contract.ProtectionUnknown)
	foreign := in.Resource
	foreign.Fence.Generation++
	code(t, a.Remove(ctx, foreign), contract.PortNotOwned)
	if err := a.Remove(ctx, in.Resource); err != nil || f.state != "" {
		t.Fatalf("remove: %v state %q", err, f.state)
	}
}
