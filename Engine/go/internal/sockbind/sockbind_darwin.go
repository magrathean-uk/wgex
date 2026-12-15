// SPDX-License-Identifier: MIT

package sockbind

import "golang.org/x/sys/unix"

// Bind sets IPV6_BOUND_IF (ipv6) or IP_BOUND_IF on fd. The file suffix also
// covers GOOS=ios.
func Bind(fd uintptr, ipv6 bool, ifindex uint32) error {
	if ipv6 {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(ifindex))
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(ifindex))
}
