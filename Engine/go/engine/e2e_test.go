// SPDX-License-Identifier: MIT

package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// P01: the rootless end-to-end proof that runs on every platform. Two engines
// on gVisor netstack TUNs talk over real loopback UDP sockets: a handshake,
// then ICMP echo and a UDP echo in both directions. No root, no NET_ADMIN, no
// kernel tun.
func TestEndToEndHandshakePingEchoBothWays(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	startUDPEcho(t, p.a)
	startUDPEcho(t, p.b)

	for _, dir := range [][2]*side{{p.a, p.b}, {p.b, p.a}} {
		from, to := dir[0], dir[1]
		ping(t, from, to, 3)
		udpEcho(t, from, to, 3)
	}

	for _, s := range []*side{p.a, p.b} {
		st := s.stats(t)
		if len(st.Peers) != 1 || st.Peers[0].LastHandshakeTime == "" {
			t.Fatalf("%s: no handshake recorded: %+v", s.addr, st)
		}
		if st.Peers[0].RxBytes == 0 || st.Peers[0].TxBytes == 0 {
			t.Fatalf("%s: no traffic counted: %+v", s.addr, st.Peers[0])
		}
	}
	if p.a.rec.count(logSentInit)+p.b.rec.count(logSentInit) == 0 {
		t.Fatal("no handshake initiation logged")
	}
}

const udpEchoPort = 7

func startUDPEcho(t *testing.T, s *side) {
	t.Helper()
	c, err := s.net.ListenUDPAddrPort(netip.AddrPortFrom(s.addr, udpEchoPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := c.WriteTo(buf[:n], from); err != nil {
				return
			}
		}
	}()
}

// udpEcho sends count datagrams from from's tunnel to to's echo server and
// expects each back unchanged. The first may race the handshake, so each
// datagram is retried for a few seconds.
func udpEcho(t *testing.T, from, to *side, count int) {
	t.Helper()
	c, err := from.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(to.addr, udpEchoPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	for i := range count {
		msg := fmt.Appendf(nil, "wgex udp echo %s->%s #%d", from.addr, to.addr, i)
		deadline := time.Now().Add(10 * time.Second)
		for {
			if time.Now().After(deadline) {
				t.Fatalf("UDP echo %s -> %s #%d: no reply", from.addr, to.addr, i)
			}
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("UDP write: %v", err)
			}
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, err := c.Read(buf)
			if err == nil && bytes.Equal(buf[:n], msg) {
				break
			}
		}
	}
}

// ping sends count ICMP echo requests from from's tunnel to to's address;
// to's netstack answers them.
//
// netstack's ICMP endpoint wakes a reader only when its receive queue goes
// from empty to non-empty, so a reply that lands before Read starts waiting,
// or any reply left in the queue, silences that endpoint for good. Each
// attempt therefore uses a fresh endpoint with its reader started before the
// request is written, and a lost attempt is retried on a new one.
func ping(t *testing.T, from, to *side, count int) {
	t.Helper()
	payload := fmt.Appendf(nil, "wgex ping %s->%s", from.addr, to.addr)
	for seq := uint16(1); seq <= uint16(count); seq++ {
		deadline := time.Now().Add(15 * time.Second)
		for !pingOnce(t, from, to, seq, payload) {
			if time.Now().After(deadline) {
				t.Fatalf("ping %s -> %s seq %d: no reply", from.addr, to.addr, seq)
			}
		}
	}
}

// pingOnce sends one echo request on a new endpoint and reports whether the
// matching reply arrived within a second.
func pingOnce(t *testing.T, from, to *side, seq uint16, payload []byte) bool {
	t.Helper()
	c, err := from.net.DialPingAddr(from.addr, to.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	got := make(chan bool, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, err := c.Read(buf)
			if err != nil {
				got <- false
				return
			}
			// Echo reply (type 0), same sequence number and payload.
			if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[6:8]) == seq && bytes.Equal(buf[8:n], payload) {
				got <- true
				return
			}
		}
	}()
	time.Sleep(5 * time.Millisecond) // let the reader start waiting
	if _, err := c.Write(icmpEcho(seq, payload)); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	return <-got
}

// icmpEcho builds an ICMPv4 echo request. The netstack ping endpoint sets the
// identifier and checksum on send, so both are left zero.
func icmpEcho(seq uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], payload)
	return b
}
