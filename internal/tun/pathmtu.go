package tun

import (
	"fmt"
	"net"
	"net/netip"
)

// PathMTU reports the interface that carries traffic to a and its MTU,
// before any route of ours is installed.
func PathMTU(a netip.Addr) (iface string, mtu int, err error) {
	if nexthopQuery(a).empty() {
		return "", 0, ErrUnsupported
	}
	return pathMTU(a, lookupNexthop, interfaceMTU)
}

func pathMTU(a netip.Addr, lookup func(netip.Addr) (nexthop, error), mtuOf func(string) (int, error)) (string, int, error) {
	hop, err := lookup(a)
	if err != nil {
		return "", 0, fmt.Errorf("tun: route to %s: %w", a, err)
	}
	mtu, err := mtuOf(hop.iface)
	if err != nil {
		return "", 0, fmt.Errorf("tun: mtu of %s: %w", hop.iface, err)
	}
	return hop.iface, mtu, nil
}

func interfaceMTU(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifc.MTU, nil
}
