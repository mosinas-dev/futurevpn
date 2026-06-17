package transport

import (
	"net/netip"
	"time"
)

// Conn is the datagram substrate over which encrypted ГРАНЬ/1 packets
// travel. It is packet-oriented: each ReadFrom/WriteTo moves one whole
// packet, and the source address is reported so the server can demultiplex
// peers and detect roaming. The crypto core is agnostic to which substrate
// implements this — rawudp today, REALITY/WebSocket later.
//
// Implementations must allow concurrent ReadFrom and WriteTo.
type Conn interface {
	// ReadFrom reads the next packet into buf, returning the number of
	// bytes and the source address. A packet larger than buf is truncated,
	// so callers size buf to the maximum expected packet.
	ReadFrom(buf []byte) (n int, from netip.AddrPort, err error)

	// WriteTo transmits one packet to to. A short write is reported as an
	// error.
	WriteTo(pkt []byte, to netip.AddrPort) error

	// SetReadDeadline bounds blocking reads; a zero time clears it.
	SetReadDeadline(t time.Time) error

	// LocalAddr is the bound local address.
	LocalAddr() netip.AddrPort

	// Close releases the substrate and unblocks any pending ReadFrom.
	Close() error
}
