// SPDX-License-Identifier: MIT
// Secret boundary: keys live only in owned buffers that Release wipes, and no error, diagnostic, profile,
// original text or formatted value ever carries key bytes in any encoding.

package profile

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"}

// leakForms extends secretForms with encodings fmt can produce from a string or []byte holding a key.
func leakForms(t *testing.T) []string {
	forms := secretForms(t)
	for _, name := range []string{"client1.key", "client2.key", "server.key", "psk1.key"} {
		k := fixtureKey(t, name)
		raw, _ := base64.StdEncoding.DecodeString(k)
		forms = append(forms, hex.EncodeToString([]byte(k)), strings.ToUpper(hex.EncodeToString([]byte(k))),
			strings.Trim(fmt.Sprint(raw), "[]"), fmt.Sprintf("%#v", raw)[len("[]byte{"):40])
	}
	return forms
}

func assertNoLeak(t *testing.T, label string, values ...any) {
	t.Helper()
	if leaked := findLeak(t, values...); leaked != "" {
		t.Fatalf("%s: key material in formatted %s", label, leaked)
	}
}

// findLeak returns the type of the first value whose formatted or JSON form contains key material.
func findLeak(t *testing.T, values ...any) string {
	forms := leakForms(t)
	for _, v := range values {
		var outputs []string
		for _, verb := range verbs {
			outputs = append(outputs, fmt.Sprintf(verb, v))
		}
		if j, err := json.Marshal(v); err == nil {
			outputs = append(outputs, string(j))
		}
		if e, ok := v.(error); ok {
			for ; e != nil; e = errors.Unwrap(e) {
				outputs = append(outputs, e.Error())
			}
		}
		for _, out := range outputs {
			for _, f := range forms {
				if strings.Contains(out, f) {
					return fmt.Sprintf("%T", v)
				}
			}
		}
	}
	return ""
}

// The detector itself must see every encoding fmt or JSON can give a key.
func TestLeakDetectorPositiveControl(t *testing.T) {
	k := fixtureKey(t, "psk1.key")
	raw, _ := base64.StdEncoding.DecodeString(k)
	type holder struct{ b []byte }
	for i, v := range []any{k, raw, holder{raw}, struct{ S string }{k}, errors.New("x " + hex.EncodeToString(raw)), []string{strings.TrimSuffix(k, "=")}} {
		if findLeak(t, v) == "" {
			t.Fatalf("control %d not detected", i)
		}
	}
}

func TestErrorsAndDiagnosticsOmitKeyBytes(t *testing.T) {
	server, psk, client2 := fixtureKey(t, "server.key"), fixtureKey(t, "psk1.key"), fixtureKey(t, "client2.key")
	raw, _ := base64.StdEncoding.DecodeString(psk)
	hexKey := hex.EncodeToString(raw)
	type input struct {
		name, text string
	}
	var inputs []input
	// A key in every field and position the parser can reject.
	for _, line := range []string{
		"Bogus = " + server, "PrivateKey = " + server, "not a pair " + server, "DNS = " + server, "Address = " + server,
		"MTU = " + hexKey, "ListenPort = " + server, "Jc = " + server, "PublicKey = " + server, "# WGEX-Exclude = " + psk,
		"PrivateKey = " + server + "x", "PrivateKey = x" + server, "[" + server + "]", server, server + " = 1",
		"Address = 10.0.0.1/32\x01" + server, "Table = " + server + " \x00",
	} {
		inputs = append(inputs, input{"Tunnel", minimal(t, line, "")})
	}
	for _, line := range []string{
		"Endpoint = " + server + ":51820", "AllowedIPs = " + server, "PersistentKeepalive = " + server, "PresharedKey = " + psk + "A",
		"PresharedKey = " + psk[:43] + "B", "PresharedKey = " + psk + "\nPresharedKey = " + psk, "Endpoint = bad endpoint",
		"PrivateKey = " + server, "PublicKey = " + client2,
	} {
		inputs = append(inputs, input{"Tunnel", minimal(t, "", line)})
	}
	inputs = append(inputs,
		input{server, minimal(t, "", "")},
		input{"Tunnel", "PrivateKey = " + server},
		input{"Tunnel", "[Interface]\nPrivateKey = " + server + "\r"},
		input{"Tunnel", minimal(t, "", "") + "[Peer]\nPublicKey=" + fixtureKey(t, "server.pub") + "\nPresharedKey=" + psk + "\n"},
		input{"Tunnel", "[Interface]\nPrivateKey = " + server + "\n\xff"},
		input{"Tunnel", strings.Replace(minimal(t, "MTU = 9000", ""), "PrivateKey", "PrivateKey", 1)},
	)
	for i, in := range inputs {
		c, err := ParseNamed([]byte(in.text), in.name, nil)
		if err == nil {
			c.Release()
			t.Fatalf("input %d parsed", i)
		}
		assertNoLeak(t, fmt.Sprintf("input %d", i), err)
		var pe *ParseError
		if errors.As(err, &pe) {
			for _, d := range pe.Diagnostics {
				assertNoLeak(t, fmt.Sprintf("input %d diagnostic", i), d)
			}
		}
	}
}

func TestParsedValuesAndDocumentsAreFreeOfKeyBytes(t *testing.T) {
	text := minimal(t, "DNS = 10.77.0.1\n# PrivateKey = "+fixtureKey(t, "server.key")+"\nPostUp = echo "+fixtureKey(t, "client2.key"),
		"PresharedKey = "+fixtureKey(t, "psk1.key")+"\nEndpoint = 192.0.2.1:51820")
	c := mustParse(t, text)
	defer c.Release()
	var held int
	for _, r := range c.Secrets.References() {
		_ = c.Secrets.WithKey(r, func(k []byte) error {
			if !zeroed(k) {
				held++
			}
			return nil
		})
	}
	if held != 2 {
		t.Fatalf("expected two held keys, got %d", held)
	}
	doc, err := FullUAPI(c.Profile, c.Secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer doc.Release()
	exported, err := ExportOriginal(c.Original, c.Secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer exported.Release()
	assertNoLeak(t, "parsed", c, *c, c.Profile, c.Secrets, &c.Secrets, c.Original, c.Diagnostics, doc, &doc, exported,
		SerialisePublic(c.Profile), c.Profile.Secrets)
	for _, d := range c.Diagnostics {
		assertNoLeak(t, "diagnostic", d)
	}
}

func TestReleaseWipesThroughEveryCopy(t *testing.T) {
	c := mustParse(t, minimal(t, "", "PresharedKey = "+fixtureKey(t, "psk1.key")))
	alias := c.Secrets
	var views [][]byte
	for _, r := range c.Secrets.References() {
		_ = c.Secrets.WithKey(r, func(k []byte) error { views = append(views, k); return nil })
	}
	doc, _ := FullUAPI(c.Profile, c.Secrets, nil)
	docAlias := doc
	docBytes := doc.Bytes()
	c.Release()
	docAlias.Release()
	for _, v := range append(views, docBytes) {
		if !zeroed(v) {
			t.Fatal("buffer not wiped")
		}
	}
	if err := alias.WithKey(c.Profile.Secrets.PrivateKey, func([]byte) error { return nil }); err != ErrReleased {
		t.Fatal("alias still usable after release")
	}
	if doc.Bytes() != nil {
		t.Fatal("document alias still readable")
	}
	alias.Release() // idempotent
}

func TestWipingParseClearsInputOnEveryPath(t *testing.T) {
	for _, text := range []string{minimal(t, "", ""), minimal(t, "Bogus = 1", ""), "[Interface]\n\xff", ""} {
		in := []byte(text)
		c, err := ParseWiping(in, nil)
		if err == nil {
			c.Release()
		}
		if !zeroed(in) {
			t.Fatal("input not wiped")
		}
	}
}
