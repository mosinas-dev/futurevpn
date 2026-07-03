// Package client drives the initiator side over a transport.Conn: it runs
// the handshake against a server and then carries data frames, handling
// server-originated control replies (PONG, epoch ACCEPT) transparently.
package client

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/transport"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const (
	maxPacketSize     = 2048
	handshakeAttempts = 4
	handshakeWait     = 1500 * time.Millisecond
	pingNonceSize     = 4
	closeCodeSize     = 2
)

// ErrHandshakeTimeout means the server did not respond within the retransmit
// budget.
var ErrHandshakeTimeout = errors.New("client: handshake timed out")

// Conn is an established client tunnel over a transport.Conn.
//
// It is safe for concurrent use: the tunnel loop reads and writes from
// different goroutines, and timers fire on their own. The session underneath
// is single-threaded, so every call into it is serialized here — the lock is
// never held across a blocking read.
type Conn struct {
	tr     transport.Conn
	server netip.AddrPort

	mu    sync.Mutex
	sess  *session.Session
	heard time.Time // last packet from the server that authenticated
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
		rep, err := awaitReply(tr, server, hc, buf)
		if err != nil {
			return nil, err
		}
		switch {
		case rep == nil:
			continue // timed out: retransmit INIT
		case rep.challenge != nil:
			// The server demands work: mine against our INIT nonce and
			// re-send. The attempt budget also bounds challenge rounds.
			sol := pow.Solve(rep.challenge.NonceS, hc.NonceC(), rep.challenge.Difficulty)
			if initMsg, err = hc.Retry(sol, time.Now()); err != nil {
				return nil, err
			}
			continue
		}
		sess := session.NewClientSession(rep.res, id.PublicKey())
		if err := confirm(tr, server, sess, rep.confirm, buf); err != nil {
			return nil, err
		}
		_ = tr.SetReadDeadline(time.Time{})
		return &Conn{tr: tr, server: server, sess: sess, heard: time.Now()}, nil
	}
	return nil, ErrHandshakeTimeout
}

// confirm repeats CONFIRM and PING until a reply proves the server holds the session.
func confirm(tr transport.Conn, server netip.AddrPort, sess *session.Session, confirmMsg, buf []byte) error {
	for range handshakeAttempts {
		if err := tr.WriteTo(confirmMsg, server); err != nil {
			return err
		}
		ping, err := sess.Seal([]wire.Frame{{Type: wire.FramePing, Payload: make([]byte, pingNonceSize)}})
		if err != nil {
			return err
		}
		if err := tr.WriteTo(ping, server); err != nil {
			return err
		}
		if err := tr.SetReadDeadline(time.Now().Add(handshakeWait)); err != nil {
			return err
		}
		ok, err := awaitSession(tr, server, sess, buf)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return ErrHandshakeTimeout
}

// awaitSession reports whether a server packet opened under sess before the deadline.
func awaitSession(tr transport.Conn, server netip.AddrPort, sess *session.Session, buf []byte) (bool, error) {
	for {
		n, from, err := tr.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return false, nil
			}
			return false, err
		}
		if from != server {
			continue
		}
		if _, err := sess.Open(buf[:n]); err == nil {
			return true, nil
		}
	}
}

// reply is one server handshake reply: either a completed RESPOND (confirm
// and res set) or a PoW challenge.
type reply struct {
	confirm   []byte
	res       *handshake.Result
	challenge *wire.Challenge
}

// awaitReply reads until a valid RESPOND or CHALLENGE arrives, returning nil
// when the read deadline fires. A RESPOND-typed packet that fails to verify
// is a hard error.
func awaitReply(tr transport.Conn, server netip.AddrPort, hc *handshake.Client, buf []byte) (*reply, error) {
	for {
		n, from, rerr := tr.ReadFrom(buf)
		if rerr != nil {
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				return nil, nil
			}
			return nil, rerr
		}
		if from != server {
			continue
		}
		typ, _, perr := wire.ParseHeader(buf[:n])
		if perr != nil {
			continue // not a handshake packet (e.g. a stray data packet)
		}
		switch typ {
		case wire.MsgChallenge:
			ch, cerr := wire.DecodeChallenge(buf[:n])
			if cerr != nil {
				continue // malformed challenge: keep waiting
			}
			return &reply{challenge: ch}, nil
		case wire.MsgRespond:
			c, r, herr := hc.RecvRespond(buf[:n])
			if herr != nil {
				return nil, herr
			}
			return &reply{confirm: c, res: r}, nil
		default:
			continue
		}
	}
}

// Send transmits payload as a single DATA frame.
func (c *Conn) Send(payload []byte) error {
	return c.sealAndSend([]wire.Frame{{Type: wire.FrameData, Payload: payload}})
}

// Ping asks the server for a PONG, proving the session is still alive.
func (c *Conn) Ping() error {
	return c.sealAndSend([]wire.Frame{{Type: wire.FramePing, Payload: make([]byte, pingNonceSize)}})
}

// SendClose tells the server the session is over, so it can drop it at once.
func (c *Conn) SendClose() error {
	return c.sealAndSend([]wire.Frame{{Type: wire.FrameClose, Payload: make([]byte, closeCodeSize)}})
}

// Heard reports when the server was last heard from under this session.
func (c *Conn) Heard() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.heard
}

// Keepalive sends an empty frame to hold the path open: NAT mappings expire
// on silence, and a tunnel that only listens would lose its return path.
func (c *Conn) Keepalive() error {
	return c.sealAndSend([]wire.Frame{{Type: wire.FrameKeepalive}})
}

func (c *Conn) sealAndSend(frames []wire.Frame) error {
	c.mu.Lock()
	pkt, err := c.sess.Seal(frames)
	c.mu.Unlock()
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
	c.mu.Lock()
	rcv, err := c.sess.Open(buf[:n])
	if err == nil {
		c.heard = time.Now()
	}
	c.mu.Unlock()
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
	c.mu.Lock()
	pkt, err := c.sess.ProposeEpoch()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.tr.WriteTo(pkt, c.server)
}

// ResendProposal repeats the outstanding EPOCH_PROPOSE.
func (c *Conn) ResendProposal() error {
	c.mu.Lock()
	pkt, err := c.sess.ResendProposal()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.tr.WriteTo(pkt, c.server)
}

// Epoch reports the current key epoch.
func (c *Conn) Epoch() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess.Epoch()
}

// SentPackets reports how many packets the current epoch has sent, the
// count a rotation policy watches.
func (c *Conn) SentPackets() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess.SendCounter()
}

// RekeyPending reports whether a rotation is still waiting to be accepted.
func (c *Conn) RekeyPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess.RekeyPending()
}

// SetReadDeadline bounds Recv, for idle-timeout and shutdown handling.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.tr.SetReadDeadline(t) }

// Peer returns the authenticated server identity.
func (c *Conn) Peer() ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess.Peer()
}

// Close shuts down the underlying transport.
func (c *Conn) Close() error { return c.tr.Close() }
