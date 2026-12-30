// SPDX-License-Identifier: MIT
package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

func TestFrameAndAdmission(t *testing.T) {
	p := ports.Principal{Owner: "1000", ConsoleEligible: true}
	q := contract.Request{ProtocolVersion: contract.ProtocolVersion, RequestID: "req-1", Operation: contract.StartIntent, Body: json.RawMessage(`{"profileID":"fixture"}`)}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err = WriteFrame(&buf, Frame{Request, q.RequestID, raw}); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRequest(f)
	if err != nil || decoded.RequestID != q.RequestID {
		t.Fatalf("decode: %v", err)
	}
	var a SecretAdmissions
	if err = a.Grant(p, q, "other", time.Now().Add(time.Minute)); !errors.Is(err, ErrDenied) {
		t.Fatal("owner bypass")
	}
	if err = a.Grant(p, q, p.Owner, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var secret bytes.Buffer
	if err = WriteFrame(&secret, Frame{Secret, q.RequestID, []byte("synthetic-secret")}); err != nil {
		t.Fatal(err)
	}
	fixture := append([]byte(nil), secret.Bytes()...)
	f, err = ReadFrame(&secret, a.Consume)
	if err != nil || string(f.Payload) != "synthetic-secret" {
		t.Fatalf("secret: %v", err)
	}
	clear(f.Payload)
	reader := bytes.NewReader(fixture)
	if _, err = ReadFrame(reader, a.Consume); !errors.Is(err, ErrDenied) {
		t.Fatal("replay accepted")
	}
	if reader.Len() != len("synthetic-secret") {
		t.Fatal("secret read before admission")
	}
	var b SecretAdmissions
	if _, err = ReadFrame(bytes.NewReader(fixture), b.Consume); !errors.Is(err, ErrDenied) {
		t.Fatal("cross-connection accepted")
	}
	if err = Authorise(p, contract.Uninstall, ""); !errors.Is(err, ErrDenied) {
		t.Fatal("non-admin accepted")
	}
	if err = Authorise(p, "unknown", ""); !errors.Is(err, ErrDenied) {
		t.Fatal("unknown accepted")
	}
	bad := []byte(`{"protocolVersion":8,"requestID":"req-1","operation":"status","owner":"1000"}`)
	if _, err = DecodeRequest(Frame{Request, "req-1", bad}); err == nil {
		t.Fatal("caller identity accepted")
	}
}
func TestVersionAndExpiry(t *testing.T) {
	var b bytes.Buffer
	if err := WriteFrame(&b, Frame{Request, "version-fixture", []byte(`{"protocolVersion":8,"requestID":"version-fixture","operation":"status"}`)}); err != nil {
		t.Fatal(err)
	}
	wire := b.Bytes()
	wire[4] = 7
	if _, err := ReadFrame(bytes.NewReader(wire), nil); err == nil {
		t.Fatal("old wire version accepted")
	}
	var a SecretAdmissions
	q := contract.Request{ProtocolVersion: contract.ProtocolVersion, RequestID: "expired", Operation: contract.StartIntent}
	// Eligible, so that only the deadline can refuse it.
	owner := ports.Principal{Owner: "fixture", ConsoleEligible: true}
	live := q
	live.RequestID = "live"
	if err := a.Grant(owner, live, "fixture", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := a.Grant(owner, q, "fixture", time.Now().Add(-time.Second)); !errors.Is(err, ErrDenied) {
		t.Fatal("expired grant accepted")
	}
	if _, pending := a.pending[q.RequestID]; pending || len(a.pending) != 1 {
		t.Fatal("expired grant left pending")
	}
}

func tooLarge(err error) bool {
	var f contract.Failure
	return errors.As(err, &f) && f.Code == contract.MessageTooLarge && f.Size != nil
}

func TestFrameBounds(t *testing.T) {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], contract.MaxFrameSize+1)
	if _, err := ReadFrame(bytes.NewReader(h[:]), nil); !tooLarge(err) {
		t.Fatal(err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 5, 8, 1, 0, 2, 'x'}), nil); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	if err := WriteFrame(io.Discard, Frame{Secret, "x", make([]byte, contract.MaxFrameSize)}); !tooLarge(err) {
		t.Fatal(err)
	}
}
func TestEventLimitsAndIsolation(t *testing.T) {
	var h Hub
	var subs []*Subscription
	for i := 0; i < contract.MaxSubscriptionsPerOwner; i++ {
		s, err := h.Subscribe("alice")
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, s)
	}
	if _, err := h.Subscribe("alice"); err == nil {
		t.Fatal("subscription limit")
	}
	other, err := h.Subscribe("bob")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for i := 0; i < contract.MaxQueuedEvents; i++ {
		if err = h.Publish("alice", contract.Event{Kind: contract.EventStatus}); err != nil {
			t.Fatal(err)
		}
		// Keep all but one subscriber current.
		for _, sub := range subs[1:] {
			<-sub.Events()
		}
	}
	select {
	case <-other.Events():
		t.Fatal("wrong owner")
	default:
	}
	if err = h.Publish("alice", contract.Event{Kind: contract.EventStatus}); !errors.Is(err, ErrBackpressure) {
		t.Fatal(err)
	}
	for _, sub := range subs[1:] {
		select {
		case _, ok := <-sub.Events():
			if !ok {
				t.Fatal("healthy subscriber closed")
			}
		default:
			t.Fatal("healthy subscriber missed event")
		}
		sub.Close()
	}
	for range subs[0].Events() {
	}
	if _, err = h.Subscribe("alice"); err != nil {
		t.Fatal(err)
	}

}
func FuzzFrameDecoder(f *testing.F) {
	var b bytes.Buffer
	_ = WriteFrame(&b, Frame{Request, "fixture", []byte(`{"protocolVersion":8,"requestID":"fixture","operation":"status"}`)})
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 6, 8, 4, 0, 1, 'a', 42})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := ReadFrame(bytes.NewReader(data), func(contract.RequestID) bool { return true })
		if err == nil && frame.Kind == Request {
			_, _ = DecodeRequest(frame)
		}
		clear(frame.Payload)
	})
}

func TestDaemonSecretRequest(t *testing.T) {
	q := contract.SecretRequest{RequestID: "daemon-1", ProfileID: "profile-1", Deadline: time.Now().Add(time.Minute).UTC()}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Frame{SecretRequest, q.RequestID, raw}); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&wire, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSecretRequest(frame)
	if err != nil || got.RequestID != q.RequestID || got.ProfileID != q.ProfileID || !got.Deadline.Equal(q.Deadline) {
		t.Fatalf("decode: %+v %v", got, err)
	}
	if _, err := DecodeSecretRequest(Frame{SecretRequest, "other", raw}); !errors.Is(err, ErrFrame) {
		t.Fatal("mismatched ID accepted")
	}
	if _, err := DecodeSecretRequest(Frame{SecretRequest, q.RequestID, []byte(`{"requestID":"daemon-1","profileID":"profile-1","deadline":"2030-01-01T00:00:00Z","owner":"alice"}`)}); !errors.Is(err, ErrFrame) {
		t.Fatal("unknown field accepted")
	}
	p := ports.Principal{Owner: "alice", ConsoleEligible: true}
	var a, other SecretAdmissions
	for _, tc := range []struct {
		p     ports.Principal
		owner contract.OwnerID
		q     contract.SecretRequest
	}{
		{ports.Principal{Owner: "alice"}, "alice", q}, {p, "bob", q}, {p, "", q},
		{p, "alice", contract.SecretRequest{RequestID: "expired", ProfileID: "profile-1", Deadline: time.Now().Add(-time.Second)}},
		{p, "alice", contract.SecretRequest{RequestID: "empty", Deadline: q.Deadline}},
	} {
		if !errors.Is(a.GrantSecretRequest(tc.p, tc.q, tc.owner), ErrDenied) {
			t.Fatal("invalid pull admitted")
		}
	}
	if err := a.GrantSecretRequest(p, q, "alice"); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(a.GrantSecretRequest(p, q, "alice"), ErrDenied) {
		t.Fatal("duplicate admitted")
	}
	var secret bytes.Buffer
	if err := WriteFrame(&secret, Frame{Secret, q.RequestID, []byte("synthetic")}); err != nil {
		t.Fatal(err)
	}
	payload := append([]byte(nil), secret.Bytes()...)
	if _, err := ReadFrame(bytes.NewReader(payload), other.Consume); !errors.Is(err, ErrDenied) {
		t.Fatal("other connection accepted")
	}
	f, err := ReadFrame(bytes.NewReader(payload), a.Consume)
	if err != nil || string(f.Payload) != "synthetic" {
		t.Fatalf("response: %v", err)
	}
	clear(f.Payload)
	if _, err := ReadFrame(bytes.NewReader(payload), a.Consume); !errors.Is(err, ErrDenied) {
		t.Fatal("replay accepted")
	}
}

func TestSecretFrameBoundBeforeAllocation(t *testing.T) {
	maxPayload := contract.MaxSecretFrameSize - 5
	if err := WriteFrame(io.Discard, Frame{Secret, "x", make([]byte, maxPayload)}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(io.Discard, Frame{Secret, "x", make([]byte, maxPayload+1)}); !tooLarge(err) {
		t.Fatal("oversize write accepted")
	}
	// The private key, and a public and a preshared key for each of 1,024 peers, as text.
	profile := bytes.Repeat([]byte{'A'}, 44+1024*2*44)
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Frame{Secret, "x", profile}); err != nil {
		t.Fatal("a profile at the peer limit does not fit")
	}
	if f, err := ReadFrame(&wire, func(contract.RequestID) bool { return true }); err != nil || len(f.Payload) != len(profile) {
		t.Fatalf("profile at the peer limit: %v", err)
	}
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], contract.MaxSecretFrameSize+1)
	header[4], header[5], header[7] = contract.ProtocolVersion, byte(Secret), 1
	r := bytes.NewReader(append(header[:], 'x'))
	called := false
	if _, err := ReadFrame(r, func(contract.RequestID) bool { called = true; return true }); !tooLarge(err) || called || r.Len() != 1 {
		t.Fatal("oversize not rejected at header")
	}
}

func FuzzSecretFrameDecoder(f *testing.F) {
	var b bytes.Buffer
	_ = WriteFrame(&b, Frame{Secret, "fixture", []byte("synthetic")})
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 6, 8, 4, 0, 1, 'a', 42})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, _ := ReadFrame(bytes.NewReader(data), func(contract.RequestID) bool { return true })
		if frame.Kind == SecretRequest {
			_, _ = DecodeSecretRequest(frame)
		}
		clear(frame.Payload)
	})
}

func TestGrantBoundsAndRevoke(t *testing.T) {
	p := ports.Principal{Owner: "alice", ConsoleEligible: true}
	var a SecretAdmissions
	deadline := time.Now().Add(time.Minute)
	q := contract.Request{ProtocolVersion: contract.ProtocolVersion, Operation: contract.InstallProfile}
	for i := 0; i < MaxPendingSecretGrants; i++ {
		q.RequestID = contract.RequestID(fmt.Sprint(i))
		if err := a.Grant(p, q, "alice", deadline); err != nil {
			t.Fatal(err)
		}
	}
	pull := contract.SecretRequest{RequestID: "pull", ProfileID: "profile", Deadline: deadline}
	var failure contract.Failure
	if err := a.GrantSecretRequest(p, pull, "alice"); !errors.As(err, &failure) || failure.Code != contract.Busy {
		t.Fatalf("expected busy: %v", err)
	}
	a.Revoke("0")
	if a.Consume("0") {
		t.Fatal("revoked grant consumed")
	}
	if err := a.GrantSecretRequest(p, pull, "alice"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.pending["1"] = time.Now().Add(-time.Second)
	a.mu.Unlock()
	q.RequestID = "new"
	if err := a.Grant(p, q, "alice", deadline); err != nil {
		t.Fatalf("expired grant not pruned: %v", err)
	}
	if a.Consume("1") || !a.Consume("pull") {
		t.Fatal("wrong grants retained")
	}
	q.RequestID = contract.RequestID(strings.Repeat("x", MaxRequestIDLength+1))
	if !errors.Is(a.Grant(p, q, "alice", deadline), ErrDenied) {
		t.Fatal("long grant ID accepted")
	}
	pull.RequestID = q.RequestID
	if !errors.Is(a.GrantSecretRequest(p, pull, "alice"), ErrDenied) {
		t.Fatal("long pull ID accepted")
	}
}

func TestRequestIDBounds(t *testing.T) {
	id := strings.Repeat("x", MaxRequestIDLength)
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Frame{Request, contract.RequestID(id), []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(&wire, nil); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(WriteFrame(io.Discard, Frame{Request, contract.RequestID(id + "x"), []byte(`{}`)}), ErrFrame) {
		t.Fatal("long ID written")
	}
	var h [8]byte
	binary.BigEndian.PutUint32(h[:4], uint32(4+MaxRequestIDLength+1))
	h[4], h[5] = contract.ProtocolVersion, byte(Secret)
	binary.BigEndian.PutUint16(h[6:], MaxRequestIDLength+1)
	r := bytes.NewReader(append(h[:], 'x'))
	if _, err := ReadFrame(r, nil); !errors.Is(err, ErrFrame) || r.Len() != 1 {
		t.Fatal("long ID not rejected before read")
	}
}

func TestAuthoriseConsoleMatrix(t *testing.T) {
	gated := []contract.Operation{contract.StartIntent, contract.SelectTransport, contract.StartCutover, contract.ConfirmCutover, contract.QuiesceForUnregister, contract.OpenCaptiveWindow, contract.ExtendCaptiveWindow, contract.CloseCaptiveWindow, contract.SetStartBeforeLoginIntent, contract.ArmOnDemand}
	for _, op := range gated {
		t.Run(string(op), func(t *testing.T) {
			for _, tc := range []struct {
				p       ports.Principal
				owner   contract.OwnerID
				allowed bool
			}{
				{ports.Principal{Owner: "alice"}, "alice", false},
				{ports.Principal{Owner: "alice", Administrator: true}, "alice", false},
				{ports.Principal{Owner: "alice", ConsoleEligible: true}, "alice", true},
				{ports.Principal{Owner: "alice", ConsoleEligible: true}, "bob", false},
				{ports.Principal{Owner: "alice", ConsoleEligible: true}, "", true},
			} {
				if (Authorise(tc.p, op, tc.owner) == nil) != tc.allowed {
					t.Fatalf("unexpected decision for %+v", tc)
				}
			}
		})
	}
	for _, console := range []bool{false, true} {
		if !errors.Is(Authorise(ports.Principal{Owner: "alice", ConsoleEligible: console}, contract.ReportWiFiNetwork, ""), ErrDenied) {
			t.Fatal("unverified app accepted")
		}
	}
	if err := Authorise(ports.Principal{Owner: "alice"}, contract.Stop, "alice"); err != nil {
		t.Fatal(err)
	}
}
