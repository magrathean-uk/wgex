// SPDX-License-Identifier: MIT
package diagnostics

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type source []Section

func (s source) DiagnosticsSections() ([]Section, error) { return s, nil }

type broken struct{}

func (broken) DiagnosticsSections() ([]Section, error) { return nil, errors.New("private error") }
func TestRedactionAndArchive(t *testing.T) {
	r, err := NewRedactor(false)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x49}, 32))
	token := "synthetic-token-special-1234"
	host := "private-endpoint.example.test"
	r.Register([]byte(token))
	r.Register([]byte(host))
	r.Register([]byte(key))
	fixtures := []string{"PrivateKey = " + key, "PresharedKey = " + key, "key fragment " + key[3:19], "endpoint " + host + ":51820", "token " + token, "route 198.51.100.5", "peer [2001:db8::42]", `{"path":"/private/channel"}`, "search domain: hidden.example.test", "uuid 01234567-89ab-4cde-8f01-012345678901"}
	if len(fixtures) == 0 {
		t.Fatal("empty fixtures")
	}
	ring := NewRing(r, 8192)
	for _, s := range fixtures {
		ring.Append("daemon", s, time.Unix(0, 0))
	}
	a, err := Build(r, []*Ring{ring}, []SectionSource{source{{DNS, strings.Join(fixtures, "\n")}}}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(a.Archive), int64(len(a.Archive)))
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{}
	for _, f := range z.File {
		rd, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(rd)
		rd.Close()
		if e != nil {
			t.Fatal(e)
		}
		contents[f.Name] = b
		for _, secret := range []string{key, key[3:19], token, host, "198.51.100.5", "2001:db8::42", "/private/channel", "hidden.example.test", "01234567-89ab-4cde-8f01-012345678901"} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("private fixture leaked in %s", f.Name)
			}
		}
	}
	if len(contents) != 3 {
		t.Fatalf("entries: %d", len(contents))
	}
	var m manifest
	if json.Unmarshal(contents["manifest.json"], &m) != nil || len(m.Entries) != 2 {
		t.Fatal("invalid manifest")
	}
	for _, entry := range m.Entries {
		sum := sha256.Sum256(contents[entry.Name])
		if entry.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatal("bad digest")
		}
	}
}
func TestRedactionFragmentsAndBounds(t *testing.T) {
	r, _ := NewRedactor(false)
	secret := "a-long-private-value-for-testing"
	r.Register([]byte(secret))
	for _, in := range []string{secret, secret[:12], secret[:15] + "\n" + secret[15:]} {
		if strings.Contains(r.Redact(in), secret[:12]) {
			t.Fatal("fragment leaked")
		}
	}
	ring := NewRing(r, 20)
	ring.Append("c", "first", time.Time{})
	ring.Append("c", "second line", time.Time{})
	ring.Append("c", "third line", time.Time{})
	if len(ring.Lines()) != 1 || ring.Lines()[0].Message != "third line" {
		t.Fatal("whole-line eviction failed")
	}
	ring.Append("c", strings.Repeat("x", 21), time.Time{})
	if len(ring.Lines()) != 1 {
		t.Fatal("oversize accepted")
	}
	if _, e := Build(r, nil, []SectionSource{broken{}}, time.Time{}); !errors.Is(e, ErrSectionUnavailable) {
		t.Fatal("source failure")
	}
	if _, e := Build(r, nil, []SectionSource{source{{Kind("../bad"), "text"}}}, time.Time{}); !errors.Is(e, ErrEncoding) {
		t.Fatal("invalid kind accepted")
	}
}
func TestUnregisteredKeyInsideARunIsRemoved(t *testing.T) {
	r, _ := NewRedactor(false)
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i*7 + 3)
	}
	for _, key := range []string{base64.StdEncoding.EncodeToString(raw[:]), base64.RawURLEncoding.EncodeToString(raw[:]), hex.EncodeToString(raw[:])} {
		for _, in := range []string{
			"/var/lib/example/a/" + key, strings.Repeat("a/", 16) + key, "end of a line\n" + key,
			key + "suffix", strings.Repeat("a", 43) + key + " next", key + key,
		} {
			out := r.Redact(in)
			for i := 0; i+9 <= len(key); i++ {
				if strings.Contains(out, key[i:i+9]) {
					t.Fatalf("part of the key stays: %q", out)
				}
			}
		}
	}
	if got := r.Redact("handshake after 3 attempts, mtu 1420"); got != "handshake after 3 attempts, mtu 1420" {
		t.Fatalf("ordinary text changed: %q", got)
	}
}
func TestConcurrentRedaction(t *testing.T) {
	r, _ := NewRedactor(false)
	ring := NewRing(r, 2048)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r.Register([]byte("private-value-123456"))
				ring.Append("test", "private-value-123456", time.Time{})
				_ = ring.Lines()
			}
		}()
	}
	wg.Wait()
	for _, line := range ring.Lines() {
		if strings.Contains(line.Message, "private-value") {
			t.Fatal("leak")
		}
	}
}

func TestEndpointOptInAndUnicode(t *testing.T) {
	r, _ := NewRedactor(true)
	if got := r.Redact("host=198.51.100.5 route 2001:db8::1"); got != "host=198.51.100.5 route 2001:db8::1" {
		t.Fatalf("endpoint opt-in changed: %s", got)
	}
	value := "ééééééééééééxyz"
	r.Register([]byte(value))
	if strings.Contains(r.Redact("éééééééééééé"), "é") {
		t.Fatal("unicode fragment leaked")
	}
}
