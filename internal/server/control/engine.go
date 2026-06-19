// Package control implements the server-side control plane: it processes
// inbound packets, runs handshakes, demultiplexes data packets to sessions
// by channel tag, tracks peer addresses (roaming), and dispatches epoch and
// ping replies. It owns no socket or TUN — a thin loop wires it to those.
package control

import (
	"crypto/ed25519"
	"net/netip"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// Outbound is a packet the engine wants transmitted to a specific address.
type Outbound struct {
	Packet []byte
	To     netip.AddrPort
}

// peer is one established session and its current address.
type peer struct {
	sess  *session.Session
	addr  netip.AddrPort
	epoch uint32            // last epoch indexed in byTag
	tags  []wire.ChannelTag // tags currently mapped to this peer
	id    ed25519.PublicKey
}

// Engine is the server control plane. It is not safe for concurrent use; a
// single goroutine should drive Handle and SealFor.
type Engine struct {
	id  crypto.SignKeypair
	hs  *handshake.Server
	now func() time.Time

	guard        *pow.Guard
	pendingLimit int

	byTag   map[wire.ChannelTag]*peer
	byID    map[string]*peer
	pending map[netip.AddrPort]*handshake.ServerPending
}

// SetGuard enables PoW admission control: once pendingLimit handshakes are
// in flight, an INIT without a valid solution is answered with CHALLENGE
// instead of spending CPU and state on it.
func (e *Engine) SetGuard(g *pow.Guard, pendingLimit int) {
	e.guard = g
	e.pendingLimit = pendingLimit
}

// NewEngine builds a server engine with identity id, admitting clients
// accepted by authorized. now supplies the clock for handshake freshness.
func NewEngine(id crypto.SignKeypair, authorized handshake.Authorizer, now func() time.Time) *Engine {
	return &Engine{
		id:      id,
		hs:      handshake.NewServer(id, authorized),
		now:     now,
		byTag:   make(map[wire.ChannelTag]*peer),
		byID:    make(map[string]*peer),
		pending: make(map[netip.AddrPort]*handshake.ServerPending),
	}
}

// Peers reports the number of established sessions.
func (e *Engine) Peers() int { return len(e.byID) }

// Handle processes one inbound packet from address from. It returns packets
// to transmit and inner payloads to deliver to the TUN. Malformed,
// unauthenticated, or unknown packets are dropped silently (nil, nil, nil).
func (e *Engine) Handle(pkt []byte, from netip.AddrPort) (out []Outbound, deliver [][]byte, err error) {
	if typ, _, herr := wire.ParseHeader(pkt); herr == nil {
		switch typ {
		case wire.MsgInit:
			return e.handleInit(pkt, from)
		case wire.MsgConfirm:
			return e.handleConfirm(pkt, from)
		default:
			return nil, nil, nil // RESPOND/CHALLENGE are not server inbound
		}
	}
	return e.handleData(pkt, from)
}

func (e *Engine) handleInit(pkt []byte, from netip.AddrPort) ([]Outbound, [][]byte, error) {
	if e.guard != nil && len(e.pending) >= e.pendingLimit {
		m, err := wire.DecodeInit(pkt)
		if err != nil {
			return nil, nil, nil
		}
		if !e.guard.Verify(addrKey(from), e.now(), m.NonceC, m.PowSol) {
			ch := e.guard.Challenge(addrKey(from), e.now())
			return []Outbound{{Packet: ch.Encode(nil), To: from}}, nil, nil
		}
	}
	respond, pending, err := e.hs.RecvInit(pkt, e.now())
	if err != nil {
		return nil, nil, nil // bad INIT: drop without creating state
	}
	e.pending[from] = pending
	return []Outbound{{Packet: respond, To: from}}, nil, nil
}

func (e *Engine) handleConfirm(pkt []byte, from netip.AddrPort) ([]Outbound, [][]byte, error) {
	pending, ok := e.pending[from]
	if !ok {
		return nil, nil, nil // unsolicited CONFIRM
	}
	delete(e.pending, from)
	res, err := pending.RecvConfirm(pkt)
	if err != nil {
		return nil, nil, nil // unauthorized or malformed
	}
	p := &peer{
		sess: session.NewServerSession(res, e.id.PublicKey()),
		addr: from,
		id:   res.PeerStatic,
	}
	e.byID[string(res.PeerStatic)] = p
	e.reindex(p)
	return nil, nil, nil
}

func (e *Engine) handleData(pkt []byte, from netip.AddrPort) ([]Outbound, [][]byte, error) {
	if len(pkt) < wire.DataHeaderSize {
		return nil, nil, nil
	}
	var tag wire.ChannelTag
	copy(tag[:], pkt[:wire.ChannelTagSize])
	p, ok := e.byTag[tag]
	if !ok {
		return nil, nil, nil // unknown channel
	}

	rcv, err := p.sess.Open(pkt)
	if err != nil {
		return nil, nil, nil // failed auth or replay: drop, no state change
	}

	// The packet authenticated, so adopting a new source address is safe.
	p.addr = from
	if p.sess.Epoch() != p.epoch {
		e.reindex(p)
	}

	var out []Outbound
	for _, r := range rcv.Replies {
		out = append(out, Outbound{Packet: r, To: p.addr})
	}
	return out, rcv.Data, nil
}

// SealFor encrypts payload as a DATA frame for the peer with the given
// identity, returning the packet and its destination. ok is false if no such
// peer is established.
func (e *Engine) SealFor(peerID ed25519.PublicKey, payload []byte) (Outbound, bool, error) {
	p, ok := e.byID[string(peerID)]
	if !ok {
		return Outbound{}, false, nil
	}
	pkt, err := p.sess.Seal([]wire.Frame{{Type: wire.FrameData, Payload: payload}})
	if err != nil {
		return Outbound{}, true, err
	}
	if p.sess.Epoch() != p.epoch {
		e.reindex(p)
	}
	return Outbound{Packet: pkt, To: p.addr}, true, nil
}

// addrKey canonicalizes a source address for PoW cookie derivation.
func addrKey(a netip.AddrPort) []byte { return []byte(a.String()) }

// reindex refreshes the channel-tag index for p, removing tags it no longer
// owns and adding its current ones. Called after any epoch change.
func (e *Engine) reindex(p *peer) {
	for _, t := range p.tags {
		if e.byTag[t] == p {
			delete(e.byTag, t)
		}
	}
	p.tags = p.sess.RecvTags()
	for _, t := range p.tags {
		e.byTag[t] = p
	}
	p.epoch = p.sess.Epoch()
}
