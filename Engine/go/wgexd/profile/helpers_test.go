// SPDX-License-Identifier: MIT
// Test helpers mirroring Packages/WGEXCore/Tests/WGEXCoreTests/CodecFixtures.swift. Only repository
// throwaway keys under Tests/Fixtures/keys enter these helpers.

package profile

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../../../.."

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil || len(b) == 0 {
		t.Fatalf("fixture %s missing or empty: %v", path, err)
	}
	return b
}

func conf(t testing.TB, name string) []byte { return readFile(t, "Tests/Fixtures/conf/"+name+".conf") }

func golden(t testing.TB, name string) []byte {
	return readFile(t, "Packages/WGEXCore/Tests/WGEXCoreTests/Golden/"+name+".uapi")
}

// keyFallback names a configuration fixture line holding the same throwaway key. Some build hosts omit
// *.key files, so those runs read private fixture keys from the conf corpus instead.
var keyFallback = map[string][2]string{
	"client1.key": {"single-peer-full-tunnel", "PrivateKey"},
	"client2.key": {"ipv6-dual-stack", "PrivateKey"},
	"server.key":  {"server-two-peers", "PrivateKey"},
	"psk1.key":    {"multi-peer-split", "PresharedKey"},
}

func fixtureKey(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "Tests/Fixtures/keys", name))
	if err != nil {
		return fallbackKey(t, name)
	}
	if k := firstKeyLine(string(b), ""); k != "" {
		return k
	}
	t.Fatalf("no key in %s", name)
	return ""
}

func fallbackKey(t testing.TB, name string) string {
	t.Helper()
	f, ok := keyFallback[name]
	if !ok {
		t.Fatalf("fixture key %s missing", name)
	}
	if k := firstKeyLine(string(conf(t, f[0])), f[1]); k != "" {
		return k
	}
	t.Fatalf("no %s in %s", f[1], f[0])
	return ""
}

// firstKeyLine returns the first non-comment line, or with field set, the value of the first "field = value" line.
func firstKeyLine(text, field string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if field == "" {
			return line
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == field {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func TestFixtureKeyFallbackAgrees(t *testing.T) {
	for name := range keyFallback {
		if _, err := os.Stat(filepath.Join(root, "Tests/Fixtures/keys", name)); err != nil {
			t.Skip("key files absent; fallback in use")
		}
		if fixtureKey(t, name) != fallbackKey(t, name) {
			t.Fatalf("fallback for %s differs", name)
		}
	}
}

func minimal(t testing.TB, iface, peer string) string {
	return "[Interface]\nPrivateKey = " + fixtureKey(t, "client1.key") + "\nAddress = 10.77.0.2/32\n" + iface +
		"\n[Peer]\nPublicKey = " + fixtureKey(t, "server.pub") + "\nAllowedIPs = 10.77.0.0/24\n" + peer + "\n"
}

// secretForms lists every encoding of every fixture secret: base64, unpadded/url base64, hex and raw bytes.
func secretForms(t testing.TB) []string {
	var out []string
	for _, name := range []string{"client1.key", "client2.key", "server.key", "psk1.key"} {
		k := fixtureKey(t, name)
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			t.Fatal(err)
		}
		url := strings.TrimSuffix(strings.NewReplacer("+", "-", "/", "_").Replace(k), "=")
		h := hex.EncodeToString(raw)
		out = append(out, k, strings.TrimSuffix(k, "="), url, h, strings.ToUpper(h), string(raw))
	}
	return out
}

func containsFixtureSecret(t testing.TB, text string) bool {
	for _, s := range secretForms(t) {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

func mustParse(t testing.TB, text string) *Configuration {
	t.Helper()
	c, err := Parse([]byte(text), nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	return c
}

func parseError(t testing.TB, err error) *ParseError {
	t.Helper()
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("expected ParseError, got %v", err)
	}
	return pe
}

func zeroed(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func hasCode(ds []Diagnostic, c Code) bool {
	for _, d := range ds {
		if d.Code == c {
			return true
		}
	}
	return false
}

func hasMessage(ds []Diagnostic, m string) bool {
	for _, d := range ds {
		if d.Message == m {
			return true
		}
	}
	return false
}

func errorMessages(p Profile) []string {
	var out []string
	for _, d := range p.Validate(false, nil) {
		if d.Severity == SeverityError {
			out = append(out, d.Message)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func mustRange(t testing.TB, s string) IPRange {
	t.Helper()
	r, err := ParseIPRange(s)
	if err != nil {
		t.Fatalf("range %s: %v", s, err)
	}
	return r
}

func mustExclusions(t testing.TB, entries ...string) Exclusions {
	t.Helper()
	x, err := NewExclusions(entries...)
	if err != nil {
		t.Fatalf("exclusions %v: %v", entries, err)
	}
	return x
}

func u16(v uint16) *uint16 { return &v }

func ranges(t testing.TB, s ...string) []IPRange {
	out := make([]IPRange, len(s))
	for i, x := range s {
		out[i] = mustRange(t, x)
	}
	return out
}

func rangeStrings(r []IPRange) []string {
	out := make([]string, len(r))
	for i, x := range r {
		out[i] = x.String()
	}
	return out
}
