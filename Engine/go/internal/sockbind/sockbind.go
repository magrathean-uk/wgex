// SPDX-License-Identifier: MIT

// Package sockbind pins a socket to one network interface so its traffic
// leaves through the underlay even while the tunnel owns the default route.
// Each platform uses its own socket option:
//
//   - darwin and ios: IP_BOUND_IF / IPV6_BOUND_IF
//   - linux: SO_BINDTODEVICE with the interface name; it needs no privileges
//     on Linux 5.7 and later for a socket not yet bound to a device
//   - windows: IP_UNICAST_IF / IPV6_UNICAST_IF
//
// Callers pass the raw descriptor from syscall.RawConn.Control. An index of 0
// is never passed: callers skip the call for an unbound socket.
package sockbind
