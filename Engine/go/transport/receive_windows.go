// SPDX-License-Identifier: MIT

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func addressInUse(err error) bool { return errors.Is(err, windows.WSAEADDRINUSE) }

func readUDP(c *net.UDPConn, b []byte, ifindex uint32) (int, netip.AddrPort, bool, error) {
	if ifindex == 0 {
		n, from, err := c.ReadFromUDPAddrPort(b)
		return n, from, true, err
	}
	var oob [128]byte
	n, oobn, flags, from, err := c.ReadMsgUDPAddrPort(b, oob[:])
	return n, from, ingressMatches(oob[:oobn], flags, ifindex), err
}

// Winsock control headers use a pointer-sized length and native alignment.
// Fail closed if packet information is absent, malformed or truncated.
func ingressMatches(oob []byte, flags int, want uint32) bool {
	if flags&windows.MSG_CTRUNC != 0 {
		return false
	}
	header := int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	alignment := int(unsafe.Sizeof(uintptr(0)))
	for len(oob) >= header {
		var length uint64
		if alignment == 8 {
			length = binary.NativeEndian.Uint64(oob[:8])
		} else {
			length = uint64(binary.NativeEndian.Uint32(oob[:4]))
		}
		if length < uint64(header) || length > uint64(len(oob)) {
			return false
		}
		level := int32(binary.NativeEndian.Uint32(oob[alignment:]))
		kind := int32(binary.NativeEndian.Uint32(oob[alignment+4:]))
		data := oob[header:int(length)]
		offset := -1
		if level == windows.IPPROTO_IP && kind == windows.IP_PKTINFO {
			offset = 4
		}
		if level == windows.IPPROTO_IPV6 && kind == windows.IPV6_PKTINFO {
			offset = 16
		}
		if offset >= 0 {
			return len(data) >= offset+4 && binary.NativeEndian.Uint32(data[offset:]) == want
		}
		step := (int(length) + alignment - 1) &^ (alignment - 1)
		if step > len(oob) {
			return false
		}
		oob = oob[step:]
	}
	return false
}
