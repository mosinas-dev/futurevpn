package control_test

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func dataFrames(s string) []wire.Frame {
	return []wire.Frame{{Type: wire.FrameData, Payload: []byte(s)}}
}

type harness struct {
	clientID crypto.SignKeypair
	serverID crypto.SignKeypair
	eng      *control.Engine
}

func newHarness(t *testing.T, authorize bool) harness {
	t.Helper()
	clientID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	allow := func(pub ed25519.PublicKey) bool {
		return authorize && pub.Equal(clientID.PublicKey())
	}
	eng := control.NewEngine(serverID, allow, time.Now)
	return harness{clientID: clientID, serverID: serverID, eng: eng}
}

// connect drives a full handshake from a fresh client against the engine and
// returns the resulting client session.
func (h harness) connect(t *testing.T, addr netip.AddrPort) *session.Session {
	t.Helper()
	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := h.eng.Handle(initMsg, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 RESPOND, got %d", len(out))
	}
	confirmMsg, res, err := c.RecvRespond(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.eng.Handle(confirmMsg, addr); err != nil {
		t.Fatal(err)
	}
	return session.NewClientSession(res, h.clientID.PublicKey())
}

func TestEngine_HandshakeRegistersPeer(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	h.connect(t, addr)
	if h.eng.Peers() != 1 {
		t.Fatalf("expected 1 peer, got %d", h.eng.Peers())
	}
}

func TestEngine_UnauthorizedClientNotRegistered(t *testing.T) {
	h := newHarness(t, false)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, _ := c.Init(time.Now())
	out, _, _ := h.eng.Handle(initMsg, addr)
	confirmMsg, _, err := c.RecvRespond(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	h.eng.Handle(confirmMsg, addr)
	if h.eng.Peers() != 0 {
		t.Fatal("unauthorized client was registered")
	}
}

func TestEngine_InboundDataDelivered(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	cs := h.connect(t, addr)

	pkt, err := cs.Seal(dataFrames("inner-packet"))
	if err != nil {
		t.Fatal(err)
	}
	_, in, err := h.eng.Handle(pkt, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Data) != 1 || !bytes.Equal(in.Data[0], []byte("inner-packet")) {
		t.Fatalf("delivered %v", in.Data)
	}
}

// Nothing downstream can hold a peer to its own address range unless the
// delivery says which peer authenticated the packet.
func TestEngine_DeliveryNamesSender(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	cs := h.connect(t, addr)

	pkt, err := cs.Seal(dataFrames("inner-packet"))
	if err != nil {
		t.Fatal(err)
	}
	_, in, err := h.eng.Handle(pkt, addr)
	if err != nil {
		t.Fatal(err)
	}
	if !in.Peer.Equal(h.clientID.PublicKey()) {
		t.Fatalf("delivery attributed to %x, want %x", in.Peer, h.clientID.PublicKey())
	}
}

// A packet that never authenticated names no one.
func TestEngine_DroppedPacketNamesNobody(t *testing.T) {
	h := newHarness(t, true)
	_, in, err := h.eng.Handle(make([]byte, 64), netip.MustParseAddrPort("1.2.3.4:5"))
	if err != nil {
		t.Fatal(err)
	}
	if in.Peer != nil || in.Data != nil {
		t.Fatalf("dropped packet produced a delivery: %v", in)
	}
}

func TestEngine_SealForReachesClient(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	cs := h.connect(t, addr)

	out, ok, err := h.eng.SealFor(h.clientID.PublicKey(), []byte("from-server"))
	if err != nil || !ok {
		t.Fatalf("SealFor failed: ok=%v err=%v", ok, err)
	}
	if out.To != addr {
		t.Fatalf("reply addr = %v, want %v", out.To, addr)
	}
	rcv, err := cs.Open(out.Packet)
	if err != nil {
		t.Fatal(err)
	}
	if len(rcv.Data) != 1 || !bytes.Equal(rcv.Data[0], []byte("from-server")) {
		t.Fatalf("client got %v", rcv.Data)
	}
}

func TestEngine_SealForUnknownPeer(t *testing.T) {
	h := newHarness(t, true)
	other, _ := crypto.GenerateSignKeypair()
	if _, ok, _ := h.eng.SealFor(other.PublicKey(), []byte("x")); ok {
		t.Fatal("SealFor reported success for unknown peer")
	}
}

// After a client roams to a new source address, the engine adopts it (only
// because the packet authenticated) and sends subsequent traffic there.
func TestEngine_RoamingUpdatesAddress(t *testing.T) {
	h := newHarness(t, true)
	addr1 := netip.MustParseAddrPort("198.51.100.7:1111")
	cs := h.connect(t, addr1)

	addr2 := netip.MustParseAddrPort("203.0.113.9:2222")
	pkt, _ := cs.Seal(dataFrames("roamed"))
	if _, _, err := h.eng.Handle(pkt, addr2); err != nil {
		t.Fatal(err)
	}

	out, ok, _ := h.eng.SealFor(h.clientID.PublicKey(), []byte("y"))
	if !ok || out.To != addr2 {
		t.Fatalf("did not roam: ok=%v to=%v want %v", ok, out.To, addr2)
	}
}

func TestEngine_UnknownTagDropped(t *testing.T) {
	h := newHarness(t, true)
	junk := make([]byte, 64) // random tag, no session
	out, in, err := h.eng.Handle(junk, netip.MustParseAddrPort("1.2.3.4:5"))
	if err != nil || out != nil || in.Data != nil {
		t.Fatalf("junk not silently dropped: out=%v in=%v err=%v", out, in, err)
	}
}

func TestEngine_MalformedInitDropped(t *testing.T) {
	h := newHarness(t, true)
	// A valid handshake header but truncated body.
	bad := []byte{0x47, 0x52, 0x01, 0x10, 0x00}
	if out, _, err := h.eng.Handle(bad, netip.MustParseAddrPort("1.2.3.4:5")); err != nil || out != nil {
		t.Fatalf("malformed INIT not dropped: out=%v err=%v", out, err)
	}
	if h.eng.Peers() != 0 {
		t.Fatal("malformed INIT created state")
	}
}
