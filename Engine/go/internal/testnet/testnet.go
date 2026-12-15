// SPDX-License-Identifier: MIT

// Package testnet holds network lookups shared by tests on every platform.
package testnet

import (
	"errors"
	"net"
)

// Loopback4 returns the interface that carries 127.0.0.1: lo0 on darwin, lo
// on Linux, "Loopback Pseudo-Interface 1" on Windows.
func Loopback4() (*net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifs {
		if ifs[i].Flags&net.FlagLoopback == 0 || ifs[i].Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifs[i].Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(net.IPv4(127, 0, 0, 1)) {
				return &ifs[i], nil
			}
		}
	}
	return nil, errors.New("no IPv4 loopback interface")
}
