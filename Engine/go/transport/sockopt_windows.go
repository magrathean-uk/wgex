// SPDX-License-Identifier: MIT

package transport

import (
	"golang.org/x/sys/windows"

	"github.com/magrathean-uk/wgex/engine/internal/sockbind"
)

// controlUDP sizes the socket buffers, makes udp6 sockets IPv6-only and binds
// the socket to ifindex when it is not 0.
func controlUDP(fd uintptr, network string, ifindex uint32) error {
	h := windows.Handle(fd)
	_ = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_RCVBUF, socketBufferSize)
	_ = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, socketBufferSize)
	if network == "udp6" {
		if err := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 1); err != nil {
			return err
		}
	}
	if ifindex == 0 {
		return nil
	}
	if err := sockbind.Bind(fd, network == "udp6", ifindex); err != nil {
		return err
	}
	if network == "udp6" {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1)
	}
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
}
