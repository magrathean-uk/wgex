// SPDX-License-Identifier: MIT

//go:build darwin || linux

package transport

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

func addressInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

func readUDP(c *net.UDPConn, b []byte, _ uint32) (int, netip.AddrPort, bool, error) {
	n, from, err := c.ReadFromUDPAddrPort(b)
	return n, from, true, err
}
