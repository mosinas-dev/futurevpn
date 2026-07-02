package control_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const (
	// guardDifficulty is cheap enough to mine inside a test.
	guardDifficulty = 8
	// unsolvableDifficulty is for tests that never mine.
	unsolvableDifficulty = 32
)

func newGuardedHarness(t *testing.T, pendingLimit int, difficulty uint8) harness {
	t.Helper()
	h := newHarness(t, true)
	g, err := pow.NewGuard(difficulty)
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

// challengedInit sends workless INITs from addr until the server challenges
// one, returning that client and its CHALLENGE.
func challengedInit(t *testing.T, h harness, addr netip.AddrPort) (*handshake.Client, *wire.Challenge) {
	t.Helper()
	for range 20 {
		c := handshake.NewClient(h.clientID, h.serverID.PublicKey())
		initMsg, err := c.Init(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		out, in, err := h.eng.Handle(initMsg, addr)
		if err != nil || in.Data != nil {
			t.Fatalf("Handle: delivered=%v err=%v", in.Data, err)
		}
		if len(out) != 1 {
			t.Fatalf("expected one reply to INIT, got %d", len(out))
		}
		// A zero solution sometimes really solves the puzzle and is rightly admitted.
		if msgTypeOf(t, out[0].Packet) != wire.MsgChallenge {
			continue
		}
		ch, err := wire.DecodeChallenge(out[0].Packet)
		if err != nil {
			t.Fatal(err)
		}
		return c, ch
	}
	t.Fatal("workless INIT never challenged")
	return nil, nil
}

func TestEngine_GuardIdleServerSkipsChallenge(t *testing.T) {
	h := newGuardedHarness(t, 4, guardDifficulty)
	// Below the pending limit the guard stays out of the way entirely.
	h.connect(t, netip.MustParseAddrPort("198.51.100.7:1111"))
	if h.eng.Peers() != 1 {
		t.Fatalf("expected 1 peer, got %d", h.eng.Peers())
	}
}

func TestEngine_GuardChallengesUnderLoad(t *testing.T) {
	h := newGuardedHarness(t, 0, guardDifficulty) // limit 0: every INIT must carry work
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	// Mine the solution and retry: the handshake must now complete.
	c, ch := challengedInit(t, h, addr)
	sol := pow.Solve(ch.NonceS, c.NonceC(), ch.Difficulty)
	retried, err := c.Retry(sol, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := h.eng.Handle(retried, addr)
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
	h := newGuardedHarness(t, 0, unsolvableDifficulty)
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
	h := newGuardedHarness(t, 0, guardDifficulty)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")
	other := netip.MustParseAddrPort("203.0.113.9:2222")

	// A solution may solve the other address's puzzle by chance, so only
	// repeated acceptance means cookies ignore the address.
	for range 3 {
		c, ch := challengedInit(t, h, addr)
		sol := pow.Solve(ch.NonceS, c.NonceC(), ch.Difficulty)
		retried, err := c.Retry(sol, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := h.eng.Handle(retried, other)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) == 1 && msgTypeOf(t, out[0].Packet) == wire.MsgChallenge {
			return
		}
	}
	t.Fatalf("solutions mined for %v keep being accepted from %v", addr, other)
}
