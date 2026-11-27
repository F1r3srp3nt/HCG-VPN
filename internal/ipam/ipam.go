// Package ipam allocates device addresses inside a workspace subnet.
package ipam

import (
	"errors"
	"net/netip"
)

// ErrFull means the subnet has no free address.
var ErrFull = errors.New("no free address in the workspace subnet")

// Allocate returns the lowest free host address in subnet. The network
// address, the gateway (first host) and the broadcast address are never
// allocated. Addresses in inUse are skipped; addresses in retired (revoked
// devices) are reused only when nothing else is free, so a revoked device's
// address is not handed to someone else while logs still refer to it.
func Allocate(subnet netip.Prefix, inUse, retired map[netip.Addr]bool) (netip.Addr, error) {
	subnet = subnet.Masked()
	gw := subnet.Addr().Next()
	var fallback netip.Addr
	for a := gw.Next(); subnet.Contains(a); a = a.Next() {
		if !subnet.Contains(a.Next()) { // broadcast
			break
		}
		if inUse[a] {
			continue
		}
		if retired[a] {
			if !fallback.IsValid() {
				fallback = a
			}
			continue
		}
		return a, nil
	}
	if fallback.IsValid() {
		return fallback, nil
	}
	return netip.Addr{}, ErrFull
}
