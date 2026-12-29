// SPDX-License-Identifier: MIT
// Package ports defines effect boundaries. Implementations must support
// idempotent apply, readback and removal restricted to demonstrably owned
// resources. A failed or uncertain teardown must retain the blocking policy.
package ports

import (
	"context"
	"net/netip"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

type Fence struct {
	Owner      contract.OwnerID
	ProfileID  contract.ProfileID
	Generation contract.Generation
}
type Resource struct {
	Fence    Fence
	ID       string
	Identity string
}
type TunnelConfig struct {
	Addresses     []netip.Prefix
	MTU           int
	Configuration []byte
} // Configuration can contain secrets; never log or persist it.
type TunnelInfo struct {
	Resource Resource
	Name     string
	Index    uint64
}
type Engine interface {
	Start(context.Context, Fence, TunnelConfig) (TunnelInfo, error)
	Stop(context.Context, Resource) error
	Observe(context.Context, Resource) (TunnelInfo, error)
}
type Route struct {
	Destination netip.Prefix
	Gateway     netip.Addr
	Interface   string
}
type RouteIntent struct {
	Resource     Resource
	EndpointPins []Route
	TunnelRoutes []Route
}
type Routes interface {
	Apply(context.Context, RouteIntent) error
	Observe(context.Context, Resource) (RouteIntent, error)
	Remove(context.Context, Resource) error
}
type ResolverIntent struct {
	Resource     Resource
	Servers      []netip.Addr
	Domains      []string
	DefaultRoute bool
}
type Resolver interface {
	Apply(context.Context, ResolverIntent) error
	// Observe answers ProtectionUnknown with only the Resource set when the resource is ours but in a state no intent describes.
	Observe(context.Context, Resource) (ResolverIntent, error)
	Remove(context.Context, Resource) error
	ResolveUnderlay(context.Context, string) ([]netip.Addr, error)
}
type FilterIntent struct {
	Resource        Resource
	Block           bool
	TunnelInterface string
	Endpoints       []netip.AddrPort
	DNSServers      []netip.Addr
}
type Filter interface {
	Apply(context.Context, FilterIntent) error
	Observe(context.Context, Resource) (FilterIntent, error)
	Remove(context.Context, Resource) error
}

// State operations must be atomic and durable. Secrets are owner-bound and
// separate from ordinary records; callers own and wipe any buffers they pass.
type State interface {
	Read(context.Context, string) ([]byte, error)
	Write(context.Context, string, []byte) error
	Delete(context.Context, string) error
	GetSecret(context.Context, contract.OwnerID, string) ([]byte, error)
	PutSecret(context.Context, contract.OwnerID, string, []byte) error
	DeleteSecret(context.Context, contract.OwnerID, string) error
}

// Principal is obtained from the authenticated connection, not the request.
type Principal struct {
	Owner         contract.OwnerID
	Administrator bool
	// ConsoleEligible is established by the trusted transport, never a request.
	// It is true only at the moment the transport was asked.
	ConsoleEligible bool
}
type Connection interface {
	// Principal reads the console right anew. Call it for every request and every
	// secret request: the login session can change while the connection is open.
	Principal() Principal
	Receive(context.Context) (contract.Request, error)
	Reply(context.Context, contract.Reply) error
	Event(context.Context, contract.Event) error
	Close() error
}
type IPC interface {
	Accept(context.Context) (Connection, error)
}
type Clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

// SecretConnection handles separately framed, bounded secret payloads only
// after admission of the correlated request. Implementations must not retain
// or log payloads and callers must wipe buffers they own.
type SecretConnection interface {
	SendSecretRequest(context.Context, contract.SecretRequest) error
	ReceiveSecret(context.Context, contract.RequestID) ([]byte, error)
}
