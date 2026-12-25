package core

import (
	"net/netip"
	"strings"
)

// clientBitsIPv6 is the smallest network that a provider gives to one home, phone or server. Its systems pick another
// address in it whenever they like.
const clientBitsIPv6 = 64

// ClientNetwork returns the addresses that the client behind addr can use: that one, or its /64 for IPv6.
func ClientNetwork(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, clientBitsIPv6).Masked()
	}
	return netip.PrefixFrom(addr, addr.BitLen())
}

// OneClient reports a source no larger than what one customer of a provider gets.
func OneClient(source netip.Prefix) bool {
	return source.Bits() >= ClientNetwork(source.Addr()).Bits()
}

// ClientKey names the client behind a source address, so that all addresses of an IPv6 /64 count as one. An IPv4 address,
// and what is not an address, stay as they are.
func ClientKey(source string) string {
	if !strings.Contains(source, ":") {
		return source
	}
	addr, err := netip.ParseAddr(source)
	switch {
	case err != nil:
		return source
	case addr.Unmap().Is4():
		return addr.Unmap().String()
	}
	return ClientNetwork(addr).String()
}
