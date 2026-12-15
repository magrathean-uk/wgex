// SPDX-License-Identifier: MIT
//go:build linux

package main

import (
	"fmt"
	"net"
	"os/user"
	"strconv"

	"github.com/magrathean-uk/wgex/engine/wgexd/linux/ipc"
)

func dial(dir, name, group string) (net.Conn, error) {
	gid, err := strconv.ParseUint(group, 10, 32)
	if err != nil {
		g, lookupErr := user.LookupGroup(group)
		if lookupErr != nil {
			return nil, fmt.Errorf("lookup socket group: %w", lookupErr)
		}
		gid, err = strconv.ParseUint(g.Gid, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid socket group ID: %w", err)
		}
	}
	return ipc.Dial(dir, name, int(gid))
}
