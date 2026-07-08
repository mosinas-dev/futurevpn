// Package control implements the server-side control plane: it processes
// inbound packets, runs handshakes, demultiplexes data packets to sessions
// by channel tag, tracks peer addresses (roaming), and dispatches epoch and
// ping replies. It owns no socket or TUN — a thin loop wires it to those.
package control

import (
	"bytes"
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

// Inbound is what one authenticated packet yielded for the tunnel: the
// inner payloads and the peer whose keys opened them. Peer is nil when
// nothing was delivered, so a caller can never forward a payload without
// knowing who is accountable for it.
type Inbound struct {
	Peer ed25519.PublicKey
	Data [][]byte
}

// pendingTTL covers the client's CONFIRM retries with room to spare.
const pendingTTL = 15 * time.Second

// peerIdleTTL outlasts several missed client keepalives.
const peerIdleTTL = 3 * time.Minute

// sweepEvery keeps an INIT flood from paying for a full scan each.
const sweepEvery = time.Second

type pendingHandshake struct {
	state   *handshake.ServerPending
	init    []byte
	respond []byte
	expires time.Time
}

// peer is one established session and its current address.
type peer struct {
	sess  *session.Session
	addr  netip.AddrPort
	epoch uint32            // last epoch indexed in byTag
	tags  []wire.ChannelTag // tags currently mapped to this peer
	id    ed25519.PublicKey
	seen  time.Time // last authenticated packet
}

// Engine is the server control plane. It is not safe for concurrent use; a
// single goroutine should drive Handle and SealFor.
type Engine struct {
	id         crypto.SignKeypair
	hs         *handshake.Server
	authorized handshake.Authorizer
	now        func() time.Time

	guard        *pow.Guard
	pendingLimit int

	byTag     map[wire.ChannelTag]*peer
	byID      map[string]*peer
	pending   map[netip.AddrPort]pendingHandshake
	lastSweep time.Time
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
		id:         id,
		hs:         handshake.NewServer(id, authorized),
		authorized: authorized,
		now:        now,
		byTag:      make(map[wire.ChannelTag]*peer),
		byID:       make(map[string]*peer),
		pending:    make(map[netip.AddrPort]pendingHandshake),
	}
}

func (e *Engine) SetAuthorizer(authorized handshake.Authorizer) int {
	e.hs = handshake.NewServer(e.id, authorized)
	e.authorized = authorized
	retired := 0
	for _, p := range e.byID {
		if !authorized(p.id) {
			e.retire(p)
			retired++
		}
	}
	return retired
}

// Peers reports the number of established sessions.
func (e *Engine) Peers() int { return len(e.byID) }

// Pending reports the number of handshakes waiting for CONFIRM.
func (e *Engine) Pending() int { return len(e.pending) }

// Expire forgets abandoned handshakes and peers silent for longer than
// peerIdleTTL. The caller runs it periodically.
func (e *Engine) Expire() {
	now := e.now()
	e.dropPending(now)
	for _, p := range e.byID {
		if now.Sub(p.seen) >= peerIdleTTL {
			e.retire(p)
		}
	}
}

// Handle processes one inbound packet from address from. It returns packets
// to transmit and what to deliver to the TUN. Malformed, unauthenticated, or
// unknown packets are dropped silently, yielding an empty Inbound.
func (e *Engine) Handle(pkt []byte, from netip.AddrPort) (out []Outbound, in Inbound, err error) {
	if typ, _, herr := wire.ParseHeader(pkt); herr == nil {
		switch typ {
		case wire.MsgInit:
			return e.handleInit(pkt, from)
		case wire.MsgConfirm:
			return e.handleConfirm(pkt, from)
		default:
			return nil, Inbound{}, nil // RESPOND/CHALLENGE are not server inbound
		}
	}
	return e.handleData(pkt, from)
}

func (e *Engine) handleInit(pkt []byte, from netip.AddrPort) ([]Outbound, Inbound, error) {
	e.sweepPending(e.now())
	if p, ok := e.pending[from]; ok && e.now().Before(p.expires) && bytes.Equal(p.init, pkt) {
		// The client retransmits INIT when RESPOND is slow: a new key exchange would orphan its CONFIRM.
		return []Outbound{{Packet: p.respond, To: from}}, Inbound{}, nil
	}
	if e.guard != nil && len(e.pending) >= e.pendingLimit {
		m, err := wire.DecodeInit(pkt)
		if err != nil {
			return nil, Inbound{}, nil
		}
		if !e.guard.Verify(addrKey(from), e.now(), m.NonceC, m.PowSol) {
			ch := e.guard.Challenge(addrKey(from), e.now())
			return []Outbound{{Packet: ch.Encode(nil), To: from}}, Inbound{}, nil
		}
	}
	respond, pending, err := e.hs.RecvInit(pkt, e.now())
	if err != nil {
		return nil, Inbound{}, nil // bad INIT: drop without creating state
	}
	e.pending[from] = pendingHandshake{
		state:   pending,
		init:    bytes.Clone(pkt),
		respond: respond,
		expires: e.now().Add(pendingTTL),
	}
	return []Outbound{{Packet: respond, To: from}}, Inbound{}, nil
}

func (e *Engine) handleConfirm(pkt []byte, from netip.AddrPort) ([]Outbound, Inbound, error) {
	pending, ok := e.pending[from]
	if !ok {
		return nil, Inbound{}, nil // unsolicited CONFIRM
	}
	delete(e.pending, from)
	if !e.now().Before(pending.expires) {
		return nil, Inbound{}, nil
	}
	res, err := pending.state.RecvConfirm(pkt)
	if err != nil {
		return nil, Inbound{}, nil // unauthorized or malformed
	}
	// The pending state checked the rule in force at INIT, which a reload may have changed.
	if !e.authorized(res.PeerStatic) {
		return nil, Inbound{}, nil
	}
	if old, ok := e.byID[string(res.PeerStatic)]; ok {
		e.retire(old)
	}
	p := &peer{
		sess: session.NewServerSession(res, e.id.PublicKey()),
		addr: from,
		id:   res.PeerStatic,
		seen: e.now(),
	}
	e.byID[string(res.PeerStatic)] = p
	e.reindex(p)
	return nil, Inbound{}, nil
}

func (e *Engine) handleData(pkt []byte, from netip.AddrPort) ([]Outbound, Inbound, error) {
	if len(pkt) < wire.DataHeaderSize {
		return nil, Inbound{}, nil
	}
	var tag wire.ChannelTag
	copy(tag[:], pkt[:wire.ChannelTagSize])
	p, ok := e.byTag[tag]
	if !ok {
		return nil, Inbound{}, nil // unknown channel
	}

	rcv, err := p.sess.Open(pkt)
	if err != nil {
		return nil, Inbound{}, nil // failed auth or replay: drop, no state change
	}

	if rcv.Closed {
		e.retire(p)
		return nil, Inbound{Peer: p.id, Data: rcv.Data}, nil
	}

	// The packet authenticated, so adopting a new source address is safe.
	p.addr = from
	p.seen = e.now()
	if p.sess.Epoch() != p.epoch {
		e.reindex(p)
	}

	var out []Outbound
	for _, r := range rcv.Replies {
		out = append(out, Outbound{Packet: r, To: p.addr})
	}
	return out, Inbound{Peer: p.id, Data: rcv.Data}, nil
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

func (e *Engine) sweepPending(now time.Time) {
	if now.Sub(e.lastSweep) < sweepEvery {
		return
	}
	e.dropPending(now)
}

func (e *Engine) dropPending(now time.Time) {
	e.lastSweep = now
	for addr, p := range e.pending {
		if !now.Before(p.expires) {
			delete(e.pending, addr)
		}
	}
}

// retire forgets p and every channel tag that still points at it.
func (e *Engine) retire(p *peer) {
	for _, t := range p.tags {
		if e.byTag[t] == p {
			delete(e.byTag, t)
		}
	}
	p.tags = nil
	if e.byID[string(p.id)] == p {
		delete(e.byID, string(p.id))
	}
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
