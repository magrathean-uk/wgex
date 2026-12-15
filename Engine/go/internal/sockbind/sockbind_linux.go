// SPDX-License-Identifier: MIT

package sockbind

import (
	"net"

	"golang.org/x/sys/unix"
)

// Bind sets SO_BINDTODEVICE on fd with the name of interface ifindex. The
// option is per socket, so ipv6 does not change it. SO_BINDTOIFINDEX is not
// used: the kernel accepts any index there, so a missing interface would only
// show up as silent packet loss.
func Bind(fd uintptr, _ bool, ifindex uint32) error {
	ifi, err := net.InterfaceByIndex(int(ifindex))
	if err != nil {
		return err
	}
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifi.Name)
}
