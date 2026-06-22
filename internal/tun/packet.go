package tun

import (
	"errors"
	"net/netip"
)

// Errors returned by ParseIPHeader. They are deliberately coarse: the tunnel
// only needs to know that a packet cannot be routed, not why in detail.
var (
	ErrShortPacket = errors.New("tun: packet shorter than its IP header")
	ErrIPVersion   = errors.New("tun: not an IPv4 or IPv6 packet")
	ErrMalformed   = errors.New("tun: malformed IP header")
)

const (
	v4HeaderSize = 20
	v6HeaderSize = 40
	v4MinIHL     = 5 // header length in 32-bit words
)

// IPHeader is the routing-relevant part of an inner IP packet: the fields
// the tunnel maps to a peer. Everything else stays opaque — the tunnel
// forwards payloads, it does not interpret them.
type IPHeader struct {
	Version int // 4 or 6
	Src     netip.Addr
	Dst     netip.Addr
}

// ParseIPHeader inspects one packet as it comes off (or goes into) a TUN
// device. Addresses are returned in their native form — IPv4 as 4 bytes —
// so they compare equal to parsed prefixes and are usable as map keys.
func ParseIPHeader(pkt []byte) (IPHeader, error) {
	if len(pkt) == 0 {
		return IPHeader{}, ErrShortPacket
	}
	switch pkt[0] >> 4 {
	case 4:
		return parseV4(pkt)
	case 6:
		return parseV6(pkt)
	default:
		return IPHeader{}, ErrIPVersion
	}
}

func parseV4(pkt []byte) (IPHeader, error) {
	if len(pkt) < v4HeaderSize {
		return IPHeader{}, ErrShortPacket
	}
	ihl := int(pkt[0] & 0x0f)
	if ihl < v4MinIHL {
		return IPHeader{}, ErrMalformed
	}
	if len(pkt) < ihl*4 {
		return IPHeader{}, ErrShortPacket // options run past the packet
	}
	return IPHeader{
		Version: 4,
		Src:     netip.AddrFrom4([4]byte(pkt[12:16])),
		Dst:     netip.AddrFrom4([4]byte(pkt[16:20])),
	}, nil
}

func parseV6(pkt []byte) (IPHeader, error) {
	if len(pkt) < v6HeaderSize {
		return IPHeader{}, ErrShortPacket
	}
	return IPHeader{
		Version: 6,
		Src:     netip.AddrFrom16([16]byte(pkt[8:24])),
		Dst:     netip.AddrFrom16([16]byte(pkt[24:40])),
	}, nil
}
