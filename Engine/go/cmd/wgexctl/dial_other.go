// SPDX-License-Identifier: MIT
//go:build !linux

package main

import (
	"errors"
	"net"
)

func dial(_, _, _ string) (net.Conn, error) {
	return nil, errors.New("local daemon transport is not supported on this platform")
}
