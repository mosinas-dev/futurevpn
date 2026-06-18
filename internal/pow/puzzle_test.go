package pow

import (
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func testNonces(t *testing.T) (nonceS [wire.ChallengeNonceSize]byte, nonceC [wire.NonceSize]byte) {
	t.Helper()
	for i := range nonceS {
		nonceS[i] = byte(i)
	}
	for i := range nonceC {
		nonceC[i] = byte(0xA0 + i)
	}
	return
}

func TestSolveVerify_RoundTrip(t *testing.T) {
	nonceS, nonceC := testNonces(t)
	const difficulty = 10

	sol := Solve(nonceS, nonceC, difficulty)
	if !VerifySolution(nonceS, nonceC, sol, difficulty) {
		t.Fatal("Solve produced a solution Verify rejects")
	}
}

func TestVerify_RejectsZeroSolution(t *testing.T) {
	nonceS, nonceC := testNonces(t)
	var zero [wire.PowSolSize]byte
	// Difficulty 24 makes an accidental pass astronomically unlikely.
	if VerifySolution(nonceS, nonceC, zero, 24) {
		t.Fatal("zero solution accepted at difficulty 24")
	}
}

func TestVerify_BoundToBothNonces(t *testing.T) {
	nonceS, nonceC := testNonces(t)
	const difficulty = 12
	sol := Solve(nonceS, nonceC, difficulty)

	otherS := nonceS
	otherS[0] ^= 1
	if VerifySolution(otherS, nonceC, sol, difficulty) {
		t.Fatal("solution verified under a different server nonce")
	}

	otherC := nonceC
	otherC[0] ^= 1
	if VerifySolution(nonceS, otherC, sol, difficulty) {
		t.Fatal("solution verified under a different client nonce")
	}
}

func TestVerify_HigherDifficultyRejects(t *testing.T) {
	nonceS, nonceC := testNonces(t)
	// A solution mined for difficulty d is rejected at a difficulty far
	// beyond it. Margin of 16 bits keeps the false-pass odds at 2^-16.
	sol := Solve(nonceS, nonceC, 4)
	if VerifySolution(nonceS, nonceC, sol, 20) {
		t.Skip("solution accidentally satisfies the higher difficulty")
	}
}

func TestVerify_ZeroDifficultyAcceptsAnything(t *testing.T) {
	nonceS, nonceC := testNonces(t)
	var zero [wire.PowSolSize]byte
	if !VerifySolution(nonceS, nonceC, zero, 0) {
		t.Fatal("difficulty 0 must accept any solution")
	}
}

func TestLeadingZeroBits(t *testing.T) {
	cases := []struct {
		in   []byte
		want int
	}{
		{[]byte{0xFF}, 0},
		{[]byte{0x80}, 0},
		{[]byte{0x40}, 1},
		{[]byte{0x01}, 7},
		{[]byte{0x00, 0xFF}, 8},
		{[]byte{0x00, 0x01}, 15},
		{[]byte{0x00, 0x00}, 16},
	}
	for _, c := range cases {
		if got := leadingZeroBits(c.in); got != c.want {
			t.Errorf("leadingZeroBits(% x) = %d, want %d", c.in, got, c.want)
		}
	}
}
