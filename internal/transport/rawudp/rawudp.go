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

// ReadFrom reads the next datagram into buf. Source addresses are unmapped
// so an IPv4 peer seen through a dual-stack socket (::ffff:a.b.c.d) compares
// equal to its plain IPv4 form.
func (c *Conn) ReadFrom(buf []byte) (int, netip.AddrPort, error) {
	n, from, err := c.pc.ReadFromUDPAddrPort(buf)
	return n, unmap(from), err
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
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
	return unmap(c.pc.LocalAddr().(*net.UDPAddr).AddrPort())
}

// Close releases the socket and unblocks any pending ReadFrom.
func (c *Conn) Close() error { return c.pc.Close() }
