package pow

import (
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const testDifficulty = 8

var (
	peerA = []byte("198.51.100.7:40000")
	peerB = []byte("198.51.100.8:40000")
	base  = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

func newTestGuard(t *testing.T) *Guard {
	t.Helper()
	g, err := NewGuard(testDifficulty)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func solveChallenge(t *testing.T, ch wire.Challenge, nonceC [wire.NonceSize]byte) [wire.PowSolSize]byte {
	t.Helper()
	return Solve(ch.NonceS, nonceC, ch.Difficulty)
}

func TestGuard_ChallengeSolveVerify(t *testing.T) {
	g := newTestGuard(t)
	_, nonceC := testNonces(t)

	ch := g.Challenge(peerA, base)
	if ch.Difficulty != testDifficulty {
		t.Fatalf("Difficulty = %d, want %d", ch.Difficulty, testDifficulty)
	}
	sol := solveChallenge(t, ch, nonceC)
	if !g.Verify(peerA, base.Add(2*time.Second), nonceC, sol) {
		t.Fatal("freshly mined solution rejected")
	}
}

func TestGuard_ChallengeIsStateless(t *testing.T) {
	g := newTestGuard(t)
	// Same peer, same slot: identical nonce — nothing is stored per client.
	a := g.Challenge(peerA, base)
	b := g.Challenge(peerA, base.Add(time.Second))
	if a.NonceS != b.NonceS {
		t.Fatal("nonce changed within one slot")
	}
	// Different peer or a later slot must change the nonce.
	if g.Challenge(peerB, base).NonceS == a.NonceS {
		t.Fatal("different peers share a nonce")
	}
	if g.Challenge(peerA, base.Add(2*cookieSlot)).NonceS == a.NonceS {
		t.Fatal("nonce survived slot rotation")
	}
}

func TestGuard_VerifyRejectsWrongPeer(t *testing.T) {
	g := newTestGuard(t)
	_, nonceC := testNonces(t)
	sol := solveChallenge(t, g.Challenge(peerA, base), nonceC)
	if g.Verify(peerB, base, nonceC, sol) {
		t.Fatal("solution for peer A verified for peer B")
	}
}

func TestGuard_VerifyAcceptsPreviousSlot(t *testing.T) {
	g := newTestGuard(t)
	_, nonceC := testNonces(t)
	// Mined at the end of a slot, arriving just after rotation.
	sol := solveChallenge(t, g.Challenge(peerA, base), nonceC)
	if !g.Verify(peerA, base.Add(cookieSlot), nonceC, sol) {
		t.Fatal("solution from the previous slot rejected")
	}
}

func TestGuard_VerifyRejectsExpiredSlot(t *testing.T) {
	g := newTestGuard(t)
	_, nonceC := testNonces(t)
	sol := solveChallenge(t, g.Challenge(peerA, base), nonceC)
	if g.Verify(peerA, base.Add(2*cookieSlot), nonceC, sol) {
		t.Fatal("solution verified two slots later")
	}
}

func TestGuard_VerifyRejectsZeroSolution(t *testing.T) {
	g, err := NewGuard(24)
	if err != nil {
		t.Fatal(err)
	}
	_, nonceC := testNonces(t)
	var zero [wire.PowSolSize]byte
	if g.Verify(peerA, base, nonceC, zero) {
		t.Fatal("zero solution accepted")
	}
}

func TestGuard_SecretsDiffer(t *testing.T) {
	// Two guards must not accept each other's cookies.
	g1, g2 := newTestGuard(t), newTestGuard(t)
	_, nonceC := testNonces(t)
	sol := solveChallenge(t, g1.Challenge(peerA, base), nonceC)
	if g2.Verify(peerA, base, nonceC, sol) {
		t.Fatal("guard accepted a solution mined against another guard's secret")
	}
}
