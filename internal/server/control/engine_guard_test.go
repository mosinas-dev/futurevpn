package control_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const guardDifficulty = 8

func newGuardedHarness(t *testing.T, pendingLimit int) harness {
	t.Helper()
	h := newHarness(t, true)
	g, err := pow.NewGuard(guardDifficulty)
	if err != nil {
		t.Fatal(err)
	}
	h.eng.SetGuard(g, pendingLimit)
	return h
}

func msgTypeOf(t *testing.T, pkt []byte) wire.MsgType {
	t.Helper()
	typ, _, err := wire.ParseHeader(pkt)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	return typ
}

func TestEngine_GuardIdleServerSkipsChallenge(t *testing.T) {
	h := newGuardedHarness(t, 4)
	// Below the pending limit the guard stays out of the way entirely.
	h.connect(t, netip.MustParseAddrPort("198.51.100.7:1111"))
	if h.eng.Peers() != 1 {
		t.Fatalf("expected 1 peer, got %d", h.eng.Peers())
	}
}

func TestEngine_GuardChallengesUnderLoad(t *testing.T) {
	h := newGuardedHarness(t, 0) // limit 0: every INIT must carry work
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, deliver, err := h.eng.Handle(initMsg, addr)
	if err != nil || deliver != nil {
		t.Fatalf("Handle: deliver=%v err=%v", deliver, err)
	}
	if len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgChallenge {
		t.Fatalf("expected a CHALLENGE, got %v", out)
	}

	// Mine the solution and retry: the handshake must now complete.
	ch, err := wire.DecodeChallenge(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	sol := pow.Solve(ch.NonceS, c.NonceC(), ch.Difficulty)
	retried, err := c.Retry(sol, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err = h.eng.Handle(retried, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgRespond {
		t.Fatalf("expected RESPOND after solved challenge, got %v", out)
	}
	confirmMsg, _, err := c.RecvRespond(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.eng.Handle(confirmMsg, addr); err != nil {
		t.Fatal(err)
	}
	if h.eng.Peers() != 1 {
		t.Fatalf("expected 1 peer after retried handshake, got %d", h.eng.Peers())
	}
}

func TestEngine_GuardKeepsChallengingWithoutWork(t *testing.T) {
	h := newGuardedHarness(t, 0)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out, _, err := h.eng.Handle(initMsg, addr)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgChallenge {
			t.Fatalf("workless INIT not challenged: %v", out)
		}
	}
	if h.eng.Peers() != 0 {
		t.Fatal("workless INIT created a peer")
	}
}

func TestEngine_GuardSolutionBoundToAddress(t *testing.T) {
	h := newGuardedHarness(t, 0)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	other := netip.MustParseAddrPort("203.0.113.9:2222")

	c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := h.eng.Handle(initMsg, addr)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := wire.DecodeChallenge(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}
	sol := pow.Solve(ch.NonceS, c.NonceC(), ch.Difficulty)
	retried, err := c.Retry(sol, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The same solution arriving from a different source address is just
	// challenged again: cookies embed the peer address.
	out, _, err = h.eng.Handle(retried, other)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || msgTypeOf(t, out[0].Packet) != wire.MsgChallenge {
		t.Fatalf("solution mined for %v accepted from %v", addr, other)
	}
}
