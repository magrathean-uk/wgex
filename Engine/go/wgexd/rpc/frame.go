// SPDX-License-Identifier: MIT
// Package rpc implements portable local IPC framing and admission primitives.
package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

// A frame is length:u32, version:u8, kind:u8, request-ID-length:u16, request-ID, payload.
// The length counts all bytes after the length field. Control payloads are JSON;
// secret payloads are opaque bytes. The request ID is repeated outside JSON so
// a receiver can reject a secret before reading or allocating its payload.
type Kind byte

const MaxRequestIDLength = 64

const (
	Request       Kind = 1
	Reply         Kind = 2
	Event         Kind = 3
	Secret        Kind = 4
	SecretRequest Kind = 5
)

var ErrFrame = errors.New("invalid frame")
var ErrDenied = errors.New("not authorised")
var ErrBackpressure = errors.New("event queue full")

type Frame struct {
	Kind    Kind
	ID      contract.RequestID
	Payload []byte
}

func validKind(k Kind) bool { return k >= Request && k <= SecretRequest }

// checkSize refuses a frame body over the limit of its kind and names the size.
func checkSize(k Kind, size uint64) error {
	limit := uint64(contract.MaxFrameSize)
	if k == Secret {
		limit = contract.MaxSecretFrameSize
	}
	if size > limit {
		reported := int(min(size, math.MaxInt32))
		return contract.Failure{Code: contract.MessageTooLarge, Size: &reported}
	}
	return nil
}
func WriteFrame(w io.Writer, f Frame) error {
	if !validKind(f.Kind) || len(f.ID) == 0 || len(f.ID) > MaxRequestIDLength {
		return ErrFrame
	}
	if err := checkSize(f.Kind, uint64(4+len(f.ID)+len(f.Payload))); err != nil {
		return err
	}
	if f.Kind != Secret && !json.Valid(f.Payload) {
		return ErrFrame
	}
	n := 4 + len(f.ID) + len(f.Payload)
	b := make([]byte, 8+len(f.ID))
	binary.BigEndian.PutUint32(b, uint32(n))
	b[4] = contract.ProtocolVersion
	b[5] = byte(f.Kind)
	binary.BigEndian.PutUint16(b[6:], uint16(len(f.ID)))
	copy(b[8:], f.ID)
	if err := writeAll(w, b); err != nil {
		return err
	}
	return writeAll(w, f.Payload)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// ReadFrame consumes a frame. admitSecret is called after its bounded header,
// before any secret bytes are read or allocated. On any error close the stream:
// an unauthorised payload is deliberately left unread.
func ReadFrame(r io.Reader, admitSecret func(contract.RequestID) bool) (Frame, error) {
	var f Frame
	var h [8]byte
	if _, err := io.ReadFull(r, h[:4]); err != nil {
		return f, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	if n < 5 {
		return f, ErrFrame
	}
	if err := checkSize(0, uint64(n)); err != nil {
		return f, err
	}
	if _, err := io.ReadFull(r, h[4:]); err != nil {
		return f, err
	}
	if h[4] != contract.ProtocolVersion {
		return f, contract.Failure{Code: contract.UnsupportedProtocolVersion}
	}
	f.Kind = Kind(h[5])
	idlen := uint32(binary.BigEndian.Uint16(h[6:]))
	if !validKind(f.Kind) || idlen == 0 || idlen > MaxRequestIDLength || idlen > n-4 {
		return Frame{}, ErrFrame
	}
	if err := checkSize(f.Kind, uint64(n)); err != nil {
		return Frame{}, err
	}
	id := make([]byte, idlen)
	if _, err := io.ReadFull(r, id); err != nil {
		return Frame{}, err
	}
	f.ID = contract.RequestID(id)
	if f.Kind == Secret && (admitSecret == nil || !admitSecret(f.ID)) {
		return Frame{}, ErrDenied
	}
	f.Payload = make([]byte, n-4-idlen)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		clear(f.Payload)
		return Frame{}, err
	}
	if f.Kind != Secret && !json.Valid(f.Payload) {
		return Frame{}, ErrFrame
	}
	return f, nil
}

// DecodeRequest enforces correlation and version before dispatch. Unknown JSON
// fields (including caller-supplied identity) are rejected.
func DecodeRequest(f Frame) (contract.Request, error) {
	var q contract.Request
	if f.Kind != Request {
		return q, ErrFrame
	}
	d := json.NewDecoder(bytes.NewReader(f.Payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return q, ErrFrame
	}
	if q.ProtocolVersion != contract.ProtocolVersion {
		return q, contract.Failure{Code: contract.UnsupportedProtocolVersion}
	}
	if q.RequestID != f.ID || q.Operation == "" {
		return q, ErrFrame
	}
	return q, nil
}

// DecodeSecretRequest checks the daemon-to-client request and its correlation.
func DecodeSecretRequest(f Frame) (contract.SecretRequest, error) {
	var q contract.SecretRequest
	if f.Kind != SecretRequest || !json.Valid(f.Payload) {
		return q, ErrFrame
	}
	d := json.NewDecoder(bytes.NewReader(f.Payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil || q.RequestID != f.ID || q.RequestID == "" || q.ProfileID == "" || q.Deadline.IsZero() {
		return contract.SecretRequest{}, ErrFrame
	}
	return q, nil
}
