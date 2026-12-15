// SPDX-License-Identifier: MIT

package sockbind

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h); x/sys/windows does not
// export them.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// Bind sets IPV6_UNICAST_IF (ipv6, index in host order) or IP_UNICAST_IF
// (index in network byte order, as Winsock documents) on fd. Winsock accepts
// any index and fails only at send time, so a missing interface is reported
// here instead.
func Bind(fd uintptr, ipv6 bool, ifindex uint32) error {
	if _, err := net.InterfaceByIndex(int(ifindex)); err != nil {
		return err
	}
	h := windows.Handle(fd)
	if ipv6 {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, int(ifindex))
	}
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], ifindex)
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(be[:])))
}
