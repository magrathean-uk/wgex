// SPDX-License-Identifier: MIT

package profile

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// compactImport is a file without optional spaces or blank lines.
func compactImport(t *testing.T, peers int, lines func(i int) string) []byte {
	var s strings.Builder
	s.WriteString("[Interface]\nPrivateKey=" + fixtureKey(t, "client1.key") + "\nAddress=2001:db8::1/128\n")
	for i := 1; i <= peers; i++ {
		s.WriteString("[Peer]\nPublicKey=" + distinctPeerKey(i) + "\n" + lines(i))
	}
	return []byte(s.String())
}

func TestNormalisedExportStaysImportable(t *testing.T) {
	manyLines := func(i int) string { return fmt.Sprintf("AllowedIPs=2001:db8:%x::/48\n", i) }
	manyBytes := func(i int) string {
		var v []string
		for j := range 5 {
			v = append(v, fmt.Sprintf("2001:db8:%x:aaaa:bbbb:cccc:dddd:%x/128", i, j))
		}
		label := strings.Repeat("a", 20)
		return "AllowedIPs=" + strings.Join(v, ",") + "\nEndpoint=" + label + "." + label + ".example:1\n"
	}
	for name, tc := range map[string]struct {
		data []byte
		gaps bool
	}{
		"usual": {compactImport(t, 1023, manyLines), true},
		"lines": {compactImport(t, 1024, manyLines), false},
		"bytes": {compactImport(t, 800, manyBytes), false},
	} {
		c := mustParse(t, string(tc.data))
		out, err := Serialise(c.Profile, c.Secrets)
		if err != nil {
			t.Fatal(name, err)
		}
		if bytes.Contains(out.Bytes(), []byte("\n\n[Peer]")) != tc.gaps {
			t.Error(name, "layout")
		}
		again := mustParse(t, string(out.Bytes()))
		if !reflect.DeepEqual(c.Profile.Interface, again.Profile.Interface) || !reflect.DeepEqual(c.Profile.Peers, again.Profile.Peers) {
			t.Error(name, "values changed")
		}
		out.Release()
		again.Release()
		c.Release()
	}
}

func TestExportLimitBoundaries(t *testing.T) {
	limit, lines := DefaultLimits.MaximumBytes, DefaultLimits.MaximumLines
	text := strings.Repeat("x", limit-10)
	if !fitsImport(text, 10) || fitsImport(text, 11) {
		t.Error("byte boundary")
	}
	if !fitsImport(strings.Repeat("\n", lines), 0) || fitsImport(strings.Repeat("\n", lines+1), 0) {
		t.Error("line boundary")
	}
	c := mustParse(t, minimal(t, "", ""))
	defer c.Release()
	p := c.Profile
	p.Interface.SearchDomains = []string{strings.Repeat("a", limit)}
	if out, err := Serialise(p, c.Secrets); err == nil || out.Bytes() != nil {
		t.Error("oversized export returned")
	}
}
