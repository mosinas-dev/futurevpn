package pow

import (
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// cookieLabel domain-separates cookie derivation from the puzzle hash.
const cookieLabel = "ГРАНЬ-pow-cookie"

// cookieSlot is the rotation period of challenge nonces. Verify accepts the
// current and the previous slot, so a client has at least cookieSlot to
// mine before its challenge expires.
const cookieSlot = 30 * time.Second

// Guard issues and verifies PoW challenges without keeping per-client
// state: the challenge nonce is derived from a process-lifetime secret, the
// time slot, and the peer's address, so any nonce a client echoes back can
// be recomputed on the spot.
type Guard struct {
	secret     [32]byte
	difficulty uint8
}

// NewGuard creates a guard demanding difficulty leading zero bits. The
// cookie secret is drawn fresh, so challenges do not survive a restart.
func NewGuard(difficulty uint8) (*Guard, error) {
	g := &Guard{difficulty: difficulty}
	if _, err := rand.Read(g.secret[:]); err != nil {
		return nil, err
	}
	return g, nil
}

// Difficulty reports the configured difficulty.
func (g *Guard) Difficulty() uint8 { return g.difficulty }

// Challenge builds the CHALLENGE message for a peer at time now.
func (g *Guard) Challenge(peer []byte, now time.Time) wire.Challenge {
	return wire.Challenge{
		NonceS:     g.cookie(peer, slotOf(now)),
		Difficulty: g.difficulty,
	}
}

// Verify reports whether sol solves a challenge this guard could have
// issued to peer within the current or previous slot.
func (g *Guard) Verify(peer []byte, now time.Time, nonceC [wire.NonceSize]byte, sol [wire.PowSolSize]byte) bool {
	slot := slotOf(now)
	return VerifySolution(g.cookie(peer, slot), nonceC, sol, g.difficulty) ||
		VerifySolution(g.cookie(peer, slot-1), nonceC, sol, g.difficulty)
}

// cookie derives the challenge nonce for one peer and slot.
func (g *Guard) cookie(peer []byte, slot uint64) [wire.ChallengeNonceSize]byte {
	var slotBytes [8]byte
	binary.BigEndian.PutUint64(slotBytes[:], slot)
	out := crypto.Derive(cookieLabel, [][]byte{g.secret[:], slotBytes[:], peer}, wire.ChallengeNonceSize)
	return [wire.ChallengeNonceSize]byte(out)
}

func slotOf(now time.Time) uint64 {
	return uint64(now.Unix()) / uint64(cookieSlot/time.Second)
}
