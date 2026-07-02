package control_test

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// A retransmitted INIT gets the same RESPOND, so the CONFIRM built from the
// first one still completes.
func TestEngine_RetransmittedInitKeepsHandshake(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := h.eng.Handle(initMsg, addr)
	if err != nil || len(first) != 1 {
		t.Fatalf("first INIT: out=%v err=%v", first, err)
	}
	again, _, err := h.eng.Handle(initMsg, addr)
	if err != nil || len(again) != 1 {
		t.Fatalf("retransmitted INIT: out=%v err=%v", again, err)
	}
	if !bytes.Equal(first[0].Packet, again[0].Packet) {
		t.Fatal("retransmitted INIT got a different RESPOND")
	}

	confirmMsg, _, err := c.RecvRespond(first[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.eng.Handle(confirmMsg, addr); err != nil {
		t.Fatal(err)
	}
	if h.eng.Peers() != 1 {
		t.Fatalf("handshake lost to the retransmit: %d peers", h.eng.Peers())
	}
}

// A fresh INIT from the same address replaces the abandoned handshake.
func TestEngine_NewInitReplacesPending(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	h.connect(t, addr)
	h.connect(t, addr)
	if h.eng.Peers() != 1 {
		t.Fatalf("expected 1 peer, got %d", h.eng.Peers())
	}
}

// After the same client handshakes again, the old session's keys open nothing.
func TestEngine_RehandshakeRetiresOldSession(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	old := h.connect(t, addr)
	fresh := h.connect(t, netip.MustParseAddrPort("198.51.100.7:2222"))

	if delivered := sendData(t, h, old, addr, "stale"); delivered {
		t.Fatal("old session still delivers after re-handshake")
	}
	if delivered := sendData(t, h, fresh, addr, "fresh"); !delivered {
		t.Fatal("new session does not deliver")
	}
}

func sendData(t *testing.T, h harness, s *session.Session, from netip.AddrPort, payload string) bool {
	t.Helper()
	pkt, err := s.Seal(dataFrames(payload))
	if err != nil {
		t.Fatal(err)
	}
	_, in, err := h.eng.Handle(pkt, from)
	if err != nil {
		t.Fatal(err)
	}
	return len(in.Data) == 1 && string(in.Data[0]) == payload
}

// A peer that has gone silent is forgotten, along with its keys.
func TestEngine_IdlePeerExpires(t *testing.T) {
	h := newClockHarness(t)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	s := h.connect(t, addr)

	h.skew = time.Hour
	h.eng.Expire()
	if h.eng.Peers() != 0 {
		t.Fatalf("silent peer kept: %d peers", h.eng.Peers())
	}
	if sendData(t, h.harness, s, addr, "late") {
		t.Fatal("expired session still delivers")
	}
}

// Any authenticated packet keeps a peer alive.
func TestEngine_ActivePeerKept(t *testing.T) {
	h := newClockHarness(t)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	s := h.connect(t, addr)

	h.skew = 2 * time.Minute
	if !sendData(t, h.harness, s, addr, "still here") {
		t.Fatal("session does not deliver")
	}
	h.skew = 4 * time.Minute
	h.eng.Expire()
	if h.eng.Peers() != 1 {
		t.Fatal("active peer expired")
	}
}

// Expire also drops abandoned handshakes without waiting for the next INIT.
func TestEngine_ExpireSweepsPending(t *testing.T) {
	h := newClockHarness(t)
	h.abandonInit(t, netip.MustParseAddrPort("198.51.100.7:1111"))
	if h.eng.Pending() != 1 {
		t.Fatalf("expected 1 pending handshake, got %d", h.eng.Pending())
	}
	h.skew = time.Minute
	h.eng.Expire()
	if h.eng.Pending() != 0 {
		t.Fatalf("abandoned handshake kept: %d pending", h.eng.Pending())
	}
}

// A peer that has just connected is not mistaken for a silent one.
func TestEngine_FreshPeerSurvivesExpire(t *testing.T) {
	h := newClockHarness(t)
	h.connect(t, netip.MustParseAddrPort("198.51.100.7:1111"))
	h.eng.Expire()
	if h.eng.Peers() != 1 {
		t.Fatal("fresh peer expired")
	}
}

// CLOSE ends the session at once instead of waiting for it to go idle.
func TestEngine_CloseRetiresPeer(t *testing.T) {
	h := newHarness(t, true)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	s := h.connect(t, addr)

	pkt, err := s.Seal([]wire.Frame{{Type: wire.FrameClose, Payload: []byte{0, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.eng.Handle(pkt, addr); err != nil {
		t.Fatal(err)
	}
	if h.eng.Peers() != 0 {
		t.Fatal("closed peer kept")
	}
	if sendData(t, h, s, addr, "after close") {
		t.Fatal("closed session still delivers")
	}
}
