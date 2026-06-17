// Package rawudp implements transport.Conn over a plain UDP socket — the
// default substrate, with zero framing overhead.
package rawudp

import (
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/transport"
)

// Conn is a UDP-backed transport.Conn. It is safe for concurrent ReadFrom
// and WriteTo.
type Conn struct {
	pc *net.UDPConn
}

var _ transport.Conn = (*Conn)(nil)

// Listen binds a UDP socket. If bind is the zero value, an ephemeral port on
// all interfaces is chosen (suitable for a client).
func Listen(bind netip.AddrPort) (*Conn, error) {
	laddr := &net.UDPAddr{}
	if bind.IsValid() {
		laddr = net.UDPAddrFromAddrPort(bind)
	}
	pc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, err
	}
	return &Conn{pc: pc}, nil
}

// ReadFrom reads the next datagram into buf.
func (c *Conn) ReadFrom(buf []byte) (int, netip.AddrPort, error) {
	return c.pc.ReadFromUDPAddrPort(buf)
}

// WriteTo sends one datagram to to, reporting a short write as an error.
func (c *Conn) WriteTo(pkt []byte, to netip.AddrPort) error {
	n, err := c.pc.WriteToUDPAddrPort(pkt, to)
	if err != nil {
		return err
	}
	if n != len(pkt) {
		return io.ErrShortWrite
	}
	return nil
}

// SetReadDeadline bounds blocking reads.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.pc.SetReadDeadline(t) }

// LocalAddr is the bound local address.
func (c *Conn) LocalAddr() netip.AddrPort {
	return c.pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close releases the socket and unblocks any pending ReadFrom.
func (c *Conn) Close() error { return c.pc.Close() }
