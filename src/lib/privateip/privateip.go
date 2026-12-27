// Package privateip checks the node's second interface address for settings and init.
package privateip

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Parse requires a host address in a private IPv4 network.
func Parse(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 8 || prefix.Bits() > 30 {
		return netip.Prefix{}, errors.New("the private address must look like 10.131.0.7/16: an IPv4 address in a private range, with its network's size")
	}
	// The first address of a network names it, and the last is for broadcast.
	network := prefix.Masked()
	last := net.IP(network.Addr().AsSlice())
	for i, bits := range net.CIDRMask(prefix.Bits(), 32) {
		last[i] |= ^bits
	}
	if prefix.Addr() == network.Addr() || net.IP(prefix.Addr().AsSlice()).Equal(last) {
		return netip.Prefix{}, fmt.Errorf("the private address %s is its network's own address or its broadcast address, not a host's", prefix.Addr())
	}
	return prefix, nil
}
