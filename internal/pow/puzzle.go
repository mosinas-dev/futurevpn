package pow

import (
	"encoding/binary"
	"math/bits"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// puzzleLabel domain-separates the puzzle hash from every other Derive use.
const puzzleLabel = "ГРАНЬ-pow"

// digestSize covers the maximum expressible difficulty (255 bits < 256).
const digestSize = 32

// puzzleDigest hashes one candidate solution against both nonces. Binding
// nonce_c makes a solution single-INIT: a second INIT needs a fresh mine
// even within the same cookie window.
func puzzleDigest(nonceS [wire.ChallengeNonceSize]byte, nonceC [wire.NonceSize]byte, sol [wire.PowSolSize]byte) []byte {
	return crypto.Derive(puzzleLabel, [][]byte{nonceS[:], nonceC[:], sol[:]}, digestSize)
}

// VerifySolution reports whether sol satisfies difficulty leading zero bits
// for the given nonces. Cost is one hash regardless of difficulty.
func VerifySolution(nonceS [wire.ChallengeNonceSize]byte, nonceC [wire.NonceSize]byte, sol [wire.PowSolSize]byte, difficulty uint8) bool {
	return leadingZeroBits(puzzleDigest(nonceS, nonceC, sol)) >= int(difficulty)
}

// Solve mines a solution by sweeping a counter through the solution bytes.
// Expected work is 2^difficulty hashes; the 128-bit search space cannot be
// exhausted for any practical difficulty.
func Solve(nonceS [wire.ChallengeNonceSize]byte, nonceC [wire.NonceSize]byte, difficulty uint8) [wire.PowSolSize]byte {
	var sol [wire.PowSolSize]byte
	for i := uint64(0); ; i++ {
		binary.BigEndian.PutUint64(sol[:8], i)
		if VerifySolution(nonceS, nonceC, sol, difficulty) {
			return sol
		}
	}
}

// leadingZeroBits counts consecutive zero bits from the start of b.
func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(x)
	}
	return n
}
