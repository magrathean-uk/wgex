// SPDX-License-Identifier: MIT
// Ported from ParsedSecrets.swift, SecretBytes.swift and SecretDocumentBuilder.swift.
//
// Secret boundary: raw keys live only in one owned []byte per Secrets, allocated once at its final size
// (Go's heap does not move objects, so clearing it wipes the only copy), and every secret-bearing
// document lives in one SecretBuffer allocated at its final size. Neither type has a printable form:
// Format, String and GoString print a fixed redaction for every fmt verb. Release wipes and is idempotent.
// Known limit: deriving the interface public key passes the private key through crypto/ecdh, whose
// unexported copy and stack temporaries Go provides no way to wipe.

package profile

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
)

const keySize = 32

// wipeObserver lets in-package tests check every wipe; nil in production.
var wipeObserver func(wiped []byte)

func wipe(b []byte) {
	clear(b)
	if wipeObserver != nil {
		wipeObserver(b)
	}
}

// Secrets holds uniquely owned raw keys indexed by public references. Copies share one store, so a
// Release through any copy wipes the keys for all of them. Its only field is a pointer, which fmt
// prints as an address even when a caller formats a struct that embeds a Secrets value.
type Secrets struct{ state *secretState }

type secretState struct {
	mu       sync.Mutex
	storage  []byte
	refs     map[SecretRef]int
	released bool
}

// NewSecrets takes ownership of packed 32-byte keys; offsets must be valid and disjoint.
func NewSecrets(storage []byte, refs map[SecretRef]int) (Secrets, error) {
	offsets := make([]int, 0, len(refs))
	for _, o := range refs {
		offsets = append(offsets, o)
	}
	sort.Ints(offsets)
	end := 0
	for _, o := range offsets {
		if o < end || o > len(storage) || len(storage)-o < keySize {
			wipe(storage)
			return Secrets{}, ErrInvalidSecretReference
		}
		end = o + keySize
	}
	copied := make(map[SecretRef]int, len(refs))
	for k, v := range refs {
		copied[k] = v
	}
	return Secrets{&secretState{storage: storage, refs: copied}}, nil
}

// References lists the held references in placeholder order.
func (s Secrets) References() []SecretRef {
	if s.state == nil {
		return nil
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	out := make([]SecretRef, 0, len(s.state.refs))
	for r := range s.state.refs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Placeholder() < out[j].Placeholder() })
	return out
}

// WithKey borrows a key for the duration of body. The slice must not escape body.
func (s Secrets) WithKey(r SecretRef, body func(key []byte) error) error {
	if s.state == nil {
		return ErrInvalidSecretReference
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.released {
		return ErrReleased
	}
	o, ok := s.state.refs[r]
	if !ok {
		return ErrInvalidSecretReference
	}
	return body(s.state.storage[o : o+keySize : o+keySize])
}

// Release wipes every key. Later use through any copy fails with ErrReleased.
func (s Secrets) Release() {
	if s.state == nil {
		return
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.storage != nil {
		wipe(s.state.storage)
	}
	s.state.storage = nil
	s.state.refs = nil
	s.state.released = true
}

const redactedSecrets = "profile.Secrets{redacted}"

func (Secrets) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redactedSecrets)) }
func (Secrets) String() string             { return redactedSecrets }
func (Secrets) GoString() string           { return redactedSecrets }

// SecretBuffer is a secret-bearing document (UAPI or restored wg-quick text) in one owned buffer.
// Copies share the buffer; Release through any copy wipes it.
type SecretBuffer struct{ state *bufferState }

type bufferState struct{ b []byte }

// Bytes borrows the content; it is wiped by Release.
func (d SecretBuffer) Bytes() []byte {
	if d.state == nil {
		return nil
	}
	return d.state.b
}
func (d SecretBuffer) Len() int { return len(d.Bytes()) }

// Release wipes the document.
func (d SecretBuffer) Release() {
	if d.state != nil && d.state.b != nil {
		wipe(d.state.b)
		d.state.b = nil
	}
}

const redactedBuffer = "profile.SecretBuffer{redacted}"

func (SecretBuffer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redactedBuffer)) }
func (SecretBuffer) String() string             { return redactedBuffer }
func (SecretBuffer) GoString() string           { return redactedBuffer }

type keyEncoding uint8

const (
	encodeBase64 keyEncoding = iota + 1
	encodeHex
)

func encodedLen(e keyEncoding) int {
	if e == encodeHex {
		return 64
	}
	return 44
}

type piece struct {
	text string
	ref  SecretRef
	enc  keyEncoding // zero for text
}

// documentBuilder collects public text and references; keys are written straight into the final buffer.
type documentBuilder struct{ pieces []piece }

func (b *documentBuilder) text(s string) { b.pieces = append(b.pieces, piece{text: s}) }
func (b *documentBuilder) key(r SecretRef, e keyEncoding) {
	b.pieces = append(b.pieces, piece{ref: r, enc: e})
}

func (b *documentBuilder) finish(s Secrets) (SecretBuffer, error) {
	total := 0
	for _, p := range b.pieces {
		if p.enc == 0 {
			total += len(p.text)
		} else {
			total += encodedLen(p.enc)
		}
	}
	out := make([]byte, total)
	cursor := 0
	for _, p := range b.pieces {
		if p.enc == 0 {
			cursor += copy(out[cursor:], p.text)
			continue
		}
		n := encodedLen(p.enc)
		err := s.WithKey(p.ref, func(k []byte) error {
			if p.enc == encodeHex {
				hex.Encode(out[cursor:cursor+n], k)
			} else {
				base64.StdEncoding.Encode(out[cursor:cursor+n], k)
			}
			return nil
		})
		if err != nil {
			wipe(out)
			return SecretBuffer{}, err
		}
		cursor += n
	}
	return SecretBuffer{&bufferState{out}}, nil
}
