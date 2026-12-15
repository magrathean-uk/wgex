// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/UAPI/UAPIEncoder.swift.

package profile

import (
	"sort"
	"strconv"
	"strings"
)

// FullUAPI is a full replacement document, including an empty peer list. Resolve host names on the underlay
// first and pass literal overrides; the saved profile is not modified. The caller releases the result.
func FullUAPI(p Profile, s Secrets, endpoints map[PublicKey]Endpoint) (SecretBuffer, error) {
	seen := map[PublicKey]bool{}
	allowed := 0
	for _, peer := range p.Peers {
		seen[peer.PublicKey] = true
		allowed += len(peer.AllowedIPs)
	}
	if len(p.Peers) > 1024 || len(seen) != len(p.Peers) || allowed > 4096 {
		return SecretBuffer{}, ErrInvalidProfile
	}
	var b documentBuilder
	b.text("private_key=")
	b.key(p.Secrets.PrivateKey, encodeHex)
	listen := 0
	if p.Interface.ListenPort != nil {
		listen = int(*p.Interface.ListenPort)
	}
	b.text("\nlisten_port=" + strconv.Itoa(listen) + "\nreplace_peers=true\n")
	for _, peer := range p.Peers {
		ref, has := p.Secrets.PresharedKeys[peer.PublicKey]
		if has != peer.HasPresharedKey {
			return SecretBuffer{}, ErrInvalidProfile
		}
		b.text("public_key=" + peer.PublicKey.Hex() + "\n")
		if has {
			b.text("preshared_key=")
			b.key(ref, encodeHex)
			b.text("\n")
		}
		endpoint, override := endpoints[peer.PublicKey]
		if !override && peer.Endpoint != nil {
			endpoint, override = *peer.Endpoint, true
		}
		if override {
			if err := validateLiteral(endpoint); err != nil {
				return SecretBuffer{}, err
			}
			b.text("endpoint=" + endpoint.String() + "\n")
		}
		keepalive := 0
		if peer.PersistentKeepalive != nil {
			keepalive = int(*peer.PersistentKeepalive)
		}
		b.text("persistent_keepalive_interval=" + strconv.Itoa(keepalive) + "\nreplace_allowed_ips=true\n")
		for _, r := range peer.AllowedIPs {
			b.text("allowed_ip=" + r.String() + "\n")
		}
	}
	return b.finish(s)
}

// EndpointUpdates is a partial document holding only the fields wgex_update_endpoints permits.
func EndpointUpdates(updates map[PublicKey]Endpoint) ([]byte, error) {
	if len(updates) > 1024 {
		return nil, ErrInvalidProfile
	}
	keys := make([]PublicKey, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Base64() < keys[j].Base64() })
	var b strings.Builder
	for _, k := range keys {
		e := updates[k]
		if err := validateLiteral(e); err != nil {
			return nil, err
		}
		b.WriteString("public_key=" + k.Hex() + "\nupdate_only=true\nendpoint=" + e.String() + "\n")
	}
	return []byte(b.String()), nil
}

func validateLiteral(e Endpoint) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if strings.Contains(e.Host, "/") {
		return ErrUnresolvedEndpoint
	}
	if _, err := ParseIPRange(e.Host); err != nil {
		return ErrUnresolvedEndpoint
	}
	return nil
}
