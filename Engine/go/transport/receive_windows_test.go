// SPDX-License-Identifier: MIT

package transport

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestIngressMatches(t *testing.T) {
	for _, tc := range []struct {
		name        string
		level, kind int
		offset      int
	}{
		{"ipv4", windows.IPPROTO_IP, windows.IP_PKTINFO, 4},
		{"ipv6", windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := int(unsafe.Sizeof(windows.WSACMSGHDR{}))
			alignment := int(unsafe.Sizeof(uintptr(0)))
			b := make([]byte, header+tc.offset+4)
			if alignment == 8 {
				binary.NativeEndian.PutUint64(b, uint64(len(b)))
			} else {
				binary.NativeEndian.PutUint32(b, uint32(len(b)))
			}
			binary.NativeEndian.PutUint32(b[alignment:], uint32(tc.level))
			binary.NativeEndian.PutUint32(b[alignment+4:], uint32(tc.kind))
			binary.NativeEndian.PutUint32(b[header+tc.offset:], 7)
			if !ingressMatches(b, 0, 7) {
				t.Fatal("selected interface rejected")
			}
			if ingressMatches(b, 0, 8) || ingressMatches(b, windows.MSG_CTRUNC, 7) || ingressMatches(b[:len(b)-1], 0, 7) || ingressMatches(nil, 0, 7) {
				t.Fatal("invalid or wrong ingress accepted")
			}
		})
	}
}

func TestAddressInUseWindows(t *testing.T) {
	if !addressInUse(fmt.Errorf("bind: %w", windows.WSAEADDRINUSE)) {
		t.Fatal("wrapped WSAEADDRINUSE not recognised")
	}
	if addressInUse(syscall.EACCES) || addressInUse(nil) {
		t.Fatal("unrelated error recognised as address in use")
	}
}
