// Package client drives the initiator side over a transport.Conn: it runs
// the handshake against a server and then carries data frames, handling
// server-originated control replies (PONG, epoch ACCEPT) transparently.
package client

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/transport"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const (
	maxPacketSize     = 2048
	handshakeAttempts = 4
	handshakeWait     = 1500 * time.Millisecond
)

// ErrHandshakeTimeout means the server did not respond within the retransmit
// budget.
var ErrHandshakeTimeout = errors.New("client: handshake timed out")

// Conn is an established client tunnel over a transport.Conn.
type Conn struct {
	tr     transport.Conn
	server netip.AddrPort
	sess   *session.Session
}

// Dial runs the handshake against server over tr and returns a live Conn.
// INIT is retransmitted with a fixed budget to ride out packet loss.
func Dial(tr transport.Conn, server netip.AddrPort, id crypto.SignKeypair, serverPub ed25519.PublicKey) (*Conn, error) {
	hc := handshake.NewClient(id, serverPub)
	initMsg, err := hc.Init(time.Now())
	if err != nil {
		return nil, err
	}

	buf := make([]byte, maxPacketSize)
	for range handshakeAttempts {
		if err := tr.WriteTo(initMsg, server); err != nil {
			return nil, err
		}
		if err := tr.SetReadDeadline(time.Now().Add(handshakeWait)); err != nil {
			return nil, err
		}
		confirm, res, ok, err := awaitRespond(tr, server, hc, buf)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue // timed out: retransmit INIT
		}
		if err := tr.WriteTo(confirm, server); err != nil {
			return nil, err
		}
		_ = tr.SetReadDeadline(time.Time{})
		return &Conn{
			tr:     tr,
			server: server,
			sess:   session.NewClientSession(res, id.PublicKey()),
		}, nil
	}
	return nil, ErrHandshakeTimeout
}

// awaitRespond reads until a valid RESPOND arrives (ok=true) or the read
// deadline fires (ok=false). A RESPOND-typed packet that fails to verify is
// a hard error.
func awaitRespond(tr transport.Conn, server netip.AddrPort, hc *handshake.Client, buf []byte) (confirm []byte, res *handshake.Result, ok bool, err error) {
	for {
		n, from, rerr := tr.ReadFrom(buf)
		if rerr != nil {
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				return nil, nil, false, nil
			}
			return nil, nil, false, rerr
		}
		if from != server {
			continue
		}
		typ, _, perr := wire.ParseHeader(buf[:n])
		if perr != nil || typ != wire.MsgRespond {
			continue // ignore non-RESPOND traffic (e.g. a stray packet)
		}
		c, r, herr := hc.RecvRespond(buf[:n])
		if herr != nil {
			return nil, nil, false, herr
		}
		return c, r, true, nil
	}
}

// Send transmits payload as a single DATA frame.
func (c *Conn) Send(payload []byte) error {
	pkt, err := c.sess.Seal([]wire.Frame{{Type: wire.FrameData, Payload: payload}})
	if err != nil {
		return err
	}
	return c.tr.WriteTo(pkt, c.server)
}

// Recv reads one packet into buf and returns its DATA payloads. Control
// frames are handled internally and their replies sent back to the server.
// Packets that are not from the server, fail authentication, or carry only
// control frames yield a nil slice with a nil error; the caller loops.
func (c *Conn) Recv(buf []byte) ([][]byte, error) {
	n, from, err := c.tr.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	if from != c.server {
		return nil, nil
	}
	rcv, err := c.sess.Open(buf[:n])
	if err != nil {
		return nil, nil // drop a bad packet, keep the tunnel alive
	}
	for _, r := range rcv.Replies {
		if err := c.tr.WriteTo(r, c.server); err != nil {
			return nil, err
		}
	}
	return rcv.Data, nil
}

// Rekey initiates an epoch rotation, sending EPOCH_PROPOSE to the server.
// The matching ACCEPT is processed transparently by a later Recv.
func (c *Conn) Rekey() error {
	pkt, err := c.sess.ProposeEpoch()
	if err != nil {
		return err
	}
	return c.tr.WriteTo(pkt, c.server)
}

// Epoch reports the current key epoch.
func (c *Conn) Epoch() uint32 { return c.sess.Epoch() }

// SetReadDeadline bounds Recv, for idle-timeout and shutdown handling.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.tr.SetReadDeadline(t) }

// Peer returns the authenticated server identity.
func (c *Conn) Peer() ed25519.PublicKey { return c.sess.Peer() }

// Close shuts down the underlying transport.
func (c *Conn) Close() error { return c.tr.Close() }
