package client

import (
	"net/netip"

	"github.com/mosinas-dev/futurevpn/internal/session"
)

const (
	udpHeaderSize  = 8
	ipv4HeaderSize = 20
	ipv6HeaderSize = 40
	minInnerMTU    = 576
)

// InnerMTU is the largest inner packet whose sealed datagram to server still
// fits an outer link of the given MTU, capped at ceiling.
func InnerMTU(ceiling, outer int, server netip.Addr) int {
	ipHeader := ipv4HeaderSize
	if server.Is6() && !server.Is4In6() {
		ipHeader = ipv6HeaderSize
	}
	fit := outer - ipHeader - udpHeaderSize - session.DataOverhead
	return max(min(ceiling, fit), minInnerMTU)
}
