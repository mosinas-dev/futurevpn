package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
)

// Ed25519 identity sizes.
const (
	SignSeedSize       = ed25519.SeedSize       // 32
	SignPublicKeySize  = ed25519.PublicKeySize  // 32
	SignPrivateKeySize = ed25519.PrivateKeySize // 64
	SignatureSize      = ed25519.SignatureSize  // 64
)

// ErrSeedSize is returned when an Ed25519 seed is not SignSeedSize bytes.
var ErrSeedSize = errors.New("crypto: Ed25519 seed must be 32 bytes")

// SignKeypair is a long-term Ed25519 identity keypair. ГРАНЬ/1 uses it to
// authenticate the handshake transcript in RESPOND and CONFIRM.
type SignKeypair struct {
	priv ed25519.PrivateKey
}

// GenerateSignKeypair creates a fresh identity keypair from the OS CSPRNG.
func GenerateSignKeypair() (SignKeypair, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SignKeypair{}, err
	}
	return SignKeypair{priv: priv}, nil
}

// SignKeypairFromSeed deterministically reconstructs a keypair from a
// 32-byte seed. Used for configuration loading and reproducible test
// vectors.
func SignKeypairFromSeed(seed []byte) (SignKeypair, error) {
	if len(seed) != SignSeedSize {
		return SignKeypair{}, ErrSeedSize
	}
	return SignKeypair{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// PublicKey returns the 32-byte public key.
func (k SignKeypair) PublicKey() ed25519.PublicKey {
	return k.priv.Public().(ed25519.PublicKey)
}

// Seed returns the 32-byte seed that reproduces this keypair via
// SignKeypairFromSeed. It is the value to persist for a long-term identity.
func (k SignKeypair) Seed() []byte {
	return k.priv.Seed()
}

// Sign produces a 64-byte signature over msg.
func (k SignKeypair) Sign(msg []byte) []byte {
	return ed25519.Sign(k.priv, msg)
}

// Verify reports whether sig is a valid signature of msg under pub. It
// returns false (never panics) for malformed public keys or signatures, as
// these may originate from untrusted config or wire input.
func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != SignPublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
