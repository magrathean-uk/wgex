// SPDX-License-Identifier: MIT

//go:build darwin || linux

package transport

import (
	"golang.org/x/sys/unix"

	"github.com/magrathean-uk/wgex/engine/internal/sockbind"
)

// controlUDP sizes the socket buffers, makes udp6 sockets IPv6-only and binds
// the socket to ifindex when it is not 0.
func controlUDP(fd uintptr, network string, ifindex uint32) error {
	_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, socketBufferSize)
	_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, socketBufferSize)
	if network == "udp6" {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			return err
		}
	}
	if ifindex == 0 {
		return nil
	}
	return sockbind.Bind(fd, network == "udp6", ifindex)
}
