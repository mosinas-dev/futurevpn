package control_test

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/session"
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
