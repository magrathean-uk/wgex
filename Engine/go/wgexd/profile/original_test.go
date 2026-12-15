// SPDX-License-Identifier: MIT
// Ports WgQuickRedactionTests.swift, WgQuickSerialiserTests.swift and the marker cases of VerificationRegressionTests.swift.

package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func symbolKey() string {
	var b [32]byte
	for i := range b {
		b[i] = 0xFB
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func redactionComment(t *testing.T, vector string) string {
	psk := fixtureKey(t, "psk1.key")
	switch vector {
	case "commentedPrivateKey":
		return "# PrivateKey = " + fixtureKey(t, "server.key")
	case "trailingPresharedKey":
		return "# PresharedKey = " + psk
	case "hex", "uppercaseHex":
		raw, _ := base64.StdEncoding.DecodeString(psk)
		h := hex.EncodeToString(raw)
		if vector == "uppercaseHex" {
			h = strings.ToUpper(h)
		}
		return "# hex = " + h
	case "base64url":
		return "# url = " + strings.TrimSuffix(strings.NewReplacer("+", "-", "/", "_").Replace(symbolKey()), "=")
	case "base64Symbols":
		return "# base64 = " + symbolKey()
	case "unpaddedBase64Symbols":
		return "# unpadded = " + strings.TrimSuffix(symbolKey(), "=")
	case "commentedPublicKey":
		return "# PublicKey = " + fixtureKey(t, "client1.pub")
	case "adjacentTokens":
		return "# (" + psk + "):" + psk
	default:
		return "# ordinary comment; keep spacing and punctuation"
	}
}

func sameProfileValues(a, b Profile) bool {
	return reflect.DeepEqual(a.Interface, b.Interface) && reflect.DeepEqual(a.Peers, b.Peers)
}

func TestUnparsedKeyShapesAreIrreversiblyRedacted(t *testing.T) {
	pattern := regexp.MustCompile(`[0-9a-fA-F]{64}|[A-Za-z0-9+/]{43}=?|[A-Za-z0-9_-]{43}`)
	for _, vector := range []string{"commentedPrivateKey", "trailingPresharedKey", "hex", "uppercaseHex", "base64url", "base64Symbols", "commentedPublicKey", "adjacentTokens", "ordinaryComment", "unpaddedBase64Symbols"} {
		t.Run(vector, func(t *testing.T) {
			comment := redactionComment(t, vector)
			base := minimal(t, "", "")
			privateLine := "PrivateKey = " + fixtureKey(t, "client1.key")
			text := base + comment // deliberately no final newline
			if vector == "trailingPresharedKey" {
				text = strings.Replace(base, privateLine, privateLine+"  "+comment, 1)
			}
			input := []byte(text)
			c, err := ParseWiping(input, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Release()
			if !zeroed(input) || containsFixtureSecret(t, c.Original.Text) {
				t.Fatal("input not wiped or secret in original")
			}
			redacted := vector != "ordinaryComment"
			if c.Original.WasRedacted() != redacted || strings.Contains(c.Original.Text, redactedMarker) != redacted {
				t.Fatal("redaction flag mismatch")
			}
			if !strings.Contains(c.Original.Text, fixtureKey(t, "server.pub")) {
				t.Fatal("parsed public key not preserved")
			}
			expectedComment := comment
			if redacted {
				expectedComment = pattern.ReplaceAllLiteralString(comment, redactedMarker)
			}
			expected := base + expectedComment
			if vector == "trailingPresharedKey" {
				expected = strings.Replace(base, privateLine, privateLine+"  "+expectedComment, 1)
			}
			exported, err := ExportOriginal(c.Original, c.Secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer exported.Release()
			if string(exported.Bytes()) != expected || (string(exported.Bytes()) == text) == redacted {
				t.Fatal("export differs from expectation")
			}
			again, err := Parse(exported.Bytes(), nil)
			if err != nil || !sameProfileValues(again.Profile, c.Profile) {
				t.Fatal("round trip differs")
			}
			again.Release()
		})
	}
}

func TestSavedFuzzReproducerKeepsSecretsOutOfOriginal(t *testing.T) {
	input, err := os.ReadFile(filepath.Join(root, "Tests/Fixtures/fuzz/reproducers/parser-secret-in-public-original-s7-i904.bin"))
	if err != nil || len(input) != 263 {
		t.Fatalf("reproducer: %v", err)
	}
	want := sha256.Sum256(input)
	c, err := ParseWiping(input, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if !zeroed(input) || containsFixtureSecret(t, c.Original.Text) || !c.Original.WasRedacted() ||
		!bytes.Equal(c.Original.SHA256OfOriginal, want[:]) || strings.Count(c.Original.Text, redactedMarker) != 1 {
		t.Fatal("reproducer original unsafe or wrong")
	}
	exported, err := ExportOriginal(c.Original, c.Secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer exported.Release()
	again, err := Parse(exported.Bytes(), nil)
	if err != nil || !reflect.DeepEqual(again.Profile.Interface, c.Profile.Interface) || again.Original.WasRedacted() || containsFixtureSecret(t, again.Original.Text) {
		t.Fatal("reproducer round trip")
	}
	again.Release()
}

func TestRejectedLinesNeverReturnRetainedText(t *testing.T) {
	for _, field := range []string{"Bogus", "PrivateKey", "not a pair"} {
		input := []byte(minimal(t, field+" = "+fixtureKey(t, "server.key"), ""))
		c, err := ParseWiping(input, nil)
		if err == nil || c != nil || !zeroed(input) || containsFixtureSecret(t, err.Error()) {
			t.Fatalf("%s: accepted or leaked", field)
		}
	}
}

func TestRedactedExportRejectsEditsAndMissingSecrets(t *testing.T) {
	c := mustParse(t, minimal(t, "", "")+redactionComment(t, "commentedPrivateKey"))
	defer c.Release()
	edited := c.Original
	edited.Text += "# edit\n"
	if _, err := ExportOriginal(edited, c.Secrets); err != ErrInvalidSecretReference {
		t.Fatal("edited original exported")
	}
	empty, _ := NewSecrets(nil, nil)
	if _, err := ExportOriginal(c.Original, empty); err != ErrInvalidSecretReference {
		t.Fatal("export without secrets")
	}
}

func TestEveryAcceptedFixtureExportsByteIdentical(t *testing.T) {
	for _, name := range []string{"single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack", "crlf-bom", "comments-and-whitespace", "server-two-peers"} {
		t.Run(name, func(t *testing.T) {
			fixture := conf(t, name)
			c, err := ParseWiping(append([]byte(nil), fixture...), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Release()
			if c.Original.WasRedacted() {
				t.Fatal("fixture reported redaction")
			}
			lossless, err := ExportOriginal(c.Original, c.Secrets)
			if err != nil || !bytes.Equal(lossless.Bytes(), fixture) {
				t.Fatal("original export not byte identical")
			}
			lossless.Release()
			normalised, err := Serialise(c.Profile, c.Secrets)
			if err != nil {
				t.Fatal(err)
			}
			again, err := ParseWiping(append([]byte(nil), normalised.Bytes()...), nil)
			normalised.Release()
			if err != nil || !sameProfileValues(again.Profile, c.Profile) {
				t.Fatalf("normalised round trip: %v", err)
			}
			again.Release()
			public := SerialisePublic(c.Profile)
			if !strings.Contains(public, "$WGEX_SECRET:") || containsFixtureSecret(t, public) || containsFixtureSecret(t, c.Original.Text) {
				t.Fatal("public text unsafe")
			}
		})
	}
}

func TestLiteralMarkersSurviveAndMissingKeysFailClosed(t *testing.T) {
	text := minimal(t, "", "") + "# literal $WGEX_SECRET:unrelated$ and $WGEX_SECRET:unterminated\n"
	c := mustParse(t, text)
	defer c.Release()
	exported, err := ExportOriginal(c.Original, c.Secrets)
	if err != nil || string(exported.Bytes()) != text {
		t.Fatal("literal markers not preserved")
	}
	exported.Release()
	empty, _ := NewSecrets(nil, nil)
	if _, err := ExportOriginal(c.Original, empty); err != ErrInvalidSecretReference {
		t.Fatal("missing keys exported")
	}
	changed := c.Original
	changed.Text += "# edit\n"
	if _, err := ExportOriginal(changed, c.Secrets); err != ErrInvalidSecretReference {
		t.Fatal("changed original exported")
	}
}

func TestMissingKeysThrowAndPartialOutputIsDiscarded(t *testing.T) {
	c, err := Parse(conf(t, "single-peer-full-tunnel"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	empty, _ := NewSecrets(nil, nil)
	if out, err := Serialise(c.Profile, empty); err != ErrInvalidSecretReference || out.Bytes() != nil {
		t.Fatal("serialised without keys")
	}
}

func TestMalformedMarkerCannotConsumeRealPlaceholder(t *testing.T) {
	for _, literal := range []string{"# literal $WGEX_SECRET:unterminated\n", "# literal $WGEX_SECRET:unterminated", "# $$\n"} {
		text := literal
		if !strings.HasSuffix(literal, "\n") {
			text += "\n"
		}
		text += minimal(t, "", "")
		c := mustParse(t, text)
		exported, err := ExportOriginal(c.Original, c.Secrets)
		if err != nil || string(exported.Bytes()) != text {
			t.Fatalf("%q: %v", literal, err)
		}
		exported.Release()
		adjacent := c.Original
		adjacent.Text = literal + c.Profile.Secrets.PrivateKey.Placeholder()
		sum := sha256.Sum256([]byte(literal + fixtureKey(t, "client1.key")))
		adjacent.SHA256OfOriginal = sum[:]
		adjacent.SHA256OfRedactedOriginal = nil
		restored, err := ExportOriginal(adjacent, c.Secrets)
		if err != nil || string(restored.Bytes()) != literal+fixtureKey(t, "client1.key") {
			t.Fatalf("%q adjacent: %v", literal, err)
		}
		restored.Release()
		c.Release()
	}
}
