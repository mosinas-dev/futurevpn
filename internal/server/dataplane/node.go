package dataplane

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/transport"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

const (
	// maxPacketSize bounds one datagram off the wire: the largest inner
	// packet plus the tunnel's own header and tag, with room to spare.
	maxPacketSize = 2048

	// queueDepth is how many packets each reader may run ahead of the
	// forwarder before it has to wait. Bounded on purpose: a burst that
	// outpaces the forwarder should back up, not consume memory.
	queueDepth = 64

	// expireEvery is how often silent peers and abandoned handshakes are dropped.
	expireEvery = 10 * time.Second
)

// Node is a running server: it carries packets between the transport and
// the TUN device, with the control engine and the routing table deciding
// what goes where.
//
// The engine and the table are not concurrency-safe, so exactly one
// goroutine touches them — the forwarder. The readers only read.
type Node struct {
	tr     transport.Conn
	dev    tun.Device
	eng    *control.Engine
	routes *Table
	log    *slog.Logger
	stats  Stats

	updates chan update
	done    chan struct{}
}

var ErrStopped = errors.New("dataplane: node stopped")

type update struct {
	routes     *Table
	authorized handshake.Authorizer
	retired    chan int
}

// NewNode wires the pieces together. A nil logger falls back to the default.
func NewNode(tr transport.Conn, dev tun.Device, eng *control.Engine, routes *Table, log *slog.Logger) *Node {
	if log == nil {
		log = slog.Default()
	}
	return &Node{tr: tr, dev: dev, eng: eng, routes: routes, log: log, updates: make(chan update), done: make(chan struct{})}
}

func (n *Node) Stats() *Stats { return &n.stats }

// Runs on the forwarder, so no packet sees the new routes with the old sessions.
func (n *Node) Update(ctx context.Context, routes *Table, authorized handshake.Authorizer) (int, error) {
	u := update{routes: routes, authorized: authorized, retired: make(chan int, 1)}
	select {
	case n.updates <- u:
		return <-u.retired, nil
	case <-n.done:
		return 0, ErrStopped
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// wirePacket is one datagram with the address it came from.
type wirePacket struct {
	pkt  []byte
	from netip.AddrPort
}

// Run forwards until ctx is cancelled or a reader fails, and returns nil on
// an orderly stop. It takes ownership of the transport and the device:
// closing them is also what releases the readers, so both are closed on
// return.
func (n *Node) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	fromWire := make(chan wirePacket, queueDepth)
	fromTUN := make(chan []byte, queueDepth)
	failed := make(chan error, 2) // buffered: a reader never blocks on exit

	go n.readWire(ctx, fromWire, failed)
	go n.readTUN(ctx, fromTUN, failed)

	defer close(n.done)
	defer n.dev.Close()
	defer n.tr.Close()

	expire := time.NewTicker(expireEvery)
	defer expire.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-expire.C:
			n.eng.Expire()
			n.publishGauges()
		case u := <-n.updates:
			n.routes = u.routes
			retired := n.eng.SetAuthorizer(u.authorized)
			n.publishGauges()
			u.retired <- retired
		case p := <-fromWire:
			n.fromPeer(p.pkt, p.from)
		case pkt := <-fromTUN:
			n.toPeer(pkt)
		}
	}
}

func (n *Node) readWire(ctx context.Context, out chan<- wirePacket, failed chan<- error) {
	for {
		// A fresh buffer per packet: it outlives this loop iteration by
		// travelling to the forwarder.
		buf := make([]byte, maxPacketSize)
		size, from, err := n.tr.ReadFrom(buf)
		if err != nil {
			failed <- shutdownErr(ctx, err)
			return
		}
		select {
		case out <- wirePacket{pkt: buf[:size], from: from}:
		case <-ctx.Done():
			return
		}
	}
}

func (n *Node) readTUN(ctx context.Context, out chan<- []byte, failed chan<- error) {
	for {
		buf := make([]byte, n.dev.MTU())
		size, err := n.dev.Read(buf)
		if err != nil {
			failed <- shutdownErr(ctx, err)
			return
		}
		select {
		case out <- buf[:size]:
		case <-ctx.Done():
			return
		}
	}
}

// fromPeer processes one datagram off the wire: handshake replies go back
// out, inner packets go to the kernel.
func (n *Node) fromPeer(pkt []byte, from netip.AddrPort) {
	n.stats.RxPackets.Add(1)
	n.stats.RxBytes.Add(uint64(len(pkt)))
	out, in, err := n.eng.Handle(pkt, from)
	n.publishGauges()
	if err != nil {
		n.log.Debug("engine error", "from", from, "err", err)
		return
	}
	for _, o := range out {
		n.send(o)
	}
	for _, inner := range in.Data {
		n.deliver(in.Peer, inner)
	}
}

// deliver writes one inner packet to the device, but only if its sender is
// entitled to the source address it wrote.
func (n *Node) deliver(peer ed25519.PublicKey, pkt []byte) {
	h, err := tun.ParseIPHeader(pkt)
	if err != nil {
		n.log.Debug("undeliverable inner packet", "err", err)
		return
	}
	if !routableSource(h.Src) {
		// A kernel announcing itself on its own segment; the tunnel does
		// not carry that, and it is not anyone pretending to be anyone.
		n.log.Debug("dropping non-routable source", "src", h.Src)
		return
	}
	if !n.routes.Owns(peer, h.Src) {
		n.stats.Dropped(DropSpoofed).Add(1)
		n.log.Warn("source address not routed to sender", "src", h.Src, "peer", peerID(peer))
		return
	}
	if _, err := n.dev.Write(pkt); err != nil {
		n.log.Error("tun write", "err", err)
		return
	}
	n.stats.Delivered.Add(1)
}

// routableSource reports whether an inner source address is one a tunnel
// carries at all — anything link-local, multicast or otherwise local to a
// segment never crosses it.
func routableSource(a netip.Addr) bool {
	return a.IsValid() &&
		!a.IsUnspecified() &&
		!a.IsLoopback() &&
		!a.IsLinkLocalUnicast() &&
		!a.IsMulticast()
}

// toPeer routes one inner packet from the kernel to the peer that owns its
// destination. Traffic between two peers goes out to the kernel and comes
// back, so routing policy stays in one place.
func (n *Node) toPeer(pkt []byte) {
	h, err := tun.ParseIPHeader(pkt)
	if err != nil {
		n.log.Debug("unroutable packet from tun", "err", err)
		return
	}
	peer, ok := n.routes.Lookup(h.Dst)
	if !ok {
		n.stats.Dropped(DropNoRoute).Add(1)
		n.log.Debug("no route", "dst", h.Dst)
		return
	}
	out, established, err := n.eng.SealFor(peer, pkt)
	if err != nil {
		n.log.Error("seal", "peer", peerID(peer), "err", err)
		return
	}
	if !established {
		n.stats.Dropped(DropNoSession).Add(1)
		n.log.Debug("peer has no session yet", "peer", peerID(peer))
		return
	}
	n.send(out)
}

func (n *Node) send(o control.Outbound) {
	if err := n.tr.WriteTo(o.Packet, o.To); err != nil {
		n.log.Debug("transport write", "to", o.To, "err", err)
		return
	}
	n.stats.TxPackets.Add(1)
	n.stats.TxBytes.Add(uint64(len(o.Packet)))
}

func (n *Node) publishGauges() {
	n.stats.Peers.Store(int64(n.eng.Peers()))
	n.stats.Pending.Store(int64(n.eng.Pending()))
}

// shutdownErr filters out the errors that are just the stop we asked for.
func shutdownErr(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// peerID is a short, log-friendly form of a peer's identity.
func peerID(peer ed25519.PublicKey) string {
	if len(peer) == 0 {
		return "unknown"
	}
	const shown = 4
	return fmtHex(peer[:min(shown, len(peer))])
}

func fmtHex(b []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexDigits[c>>4], hexDigits[c&0x0f])
	}
	return string(out)
}
