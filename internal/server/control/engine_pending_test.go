package control_test

import (
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// clockHarness is an engine whose clock the test can move forward.
type clockHarness struct {
	harness
	skew time.Duration
}

func newClockHarness(t *testing.T) *clockHarness {
	t.Helper()
	clientID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	h := &clockHarness{}
	allow := func(pub ed25519.PublicKey) bool { return pub.Equal(clientID.PublicKey()) }
	now := func() time.Time { return time.Now().Add(h.skew) }
	h.harness = harness{clientID: clientID, serverID: serverID, eng: control.NewEngine(serverID, allow, now)}
	return h
}

// abandonInit sends an INIT from addr and never answers the RESPOND.
func (h *clockHarness) abandonInit(t *testing.T, addr netip.AddrPort) []control.Outbound {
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
	return out
}

// Expired handshakes stop counting toward the proof-of-work limit.
func TestEngine_AbandonedHandshakesExpire(t *testing.T) {
	h := newClockHarness(t)
	// A zero solution must never pass by luck here.
	g, err := pow.NewGuard(32)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 3
	h.eng.SetGuard(g, limit)

	for i := range limit {
		h.abandonInit(t, netip.MustParseAddrPort(fmt.Sprintf("198.51.100.%d:1111", i+1)))
	}
	late := netip.MustParseAddrPort("203.0.113.9:2222")
	if out := h.abandonInit(t, late); len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgChallenge {
		t.Fatalf("full pending table should challenge, got %v", out)
	}

	h.skew = time.Minute
	if out := h.abandonInit(t, late); len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgRespond {
		t.Fatalf("expired handshakes still count against the limit, got %v", out)
	}
}

// A CONFIRM arriving long after its RESPOND finds nothing to complete.
func TestEngine_ExpiredHandshakeNotCompleted(t *testing.T) {
	h := newClockHarness(t)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := h.eng.Handle(initMsg, addr)
	if err != nil || len(out) != 1 {
		t.Fatalf("Handle INIT: out=%v err=%v", out, err)
	}
	confirmMsg, _, err := c.RecvRespond(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}

	h.skew = time.Minute
	if _, _, err := h.eng.Handle(confirmMsg, addr); err != nil {
		t.Fatal(err)
	}
	if h.eng.Peers() != 0 {
		t.Fatal("expired handshake was completed")
	}
}
