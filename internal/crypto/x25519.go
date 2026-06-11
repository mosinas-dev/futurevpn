package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
)

// X25519KeySize is the byte length of an X25519 private seed, public key,
// and shared secret.
const X25519KeySize = 32

// ErrX25519SeedSize is returned when an X25519 seed is the wrong length.
var ErrX25519SeedSize = errors.New("crypto: X25519 seed must be 32 bytes")

// X25519Keypair is an ephemeral X25519 keypair used for the classical half
// of the ГРАНЬ/1 hybrid key agreement and for per-epoch rekeying.
type X25519Keypair struct {
	priv *ecdh.PrivateKey
}

// GenerateX25519 creates a fresh ephemeral keypair from the OS CSPRNG.
func GenerateX25519() (X25519Keypair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return X25519Keypair{}, err
	}
	return X25519Keypair{priv: priv}, nil
}

// X25519FromSeed deterministically reconstructs a keypair from a 32-byte
// seed. Used for reproducible test vectors.
func X25519FromSeed(seed []byte) (X25519Keypair, error) {
	if len(seed) != X25519KeySize {
		return X25519Keypair{}, ErrX25519SeedSize
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return X25519Keypair{}, err
	}
	return X25519Keypair{priv: priv}, nil
}

// PublicKey returns the 32-byte public key.
func (k X25519Keypair) PublicKey() []byte {
	return k.priv.PublicKey().Bytes()
}

// DH computes the shared secret with peerPub. It returns an error for a
// malformed peer key or a low-order point (which would yield an all-zero,
// insecure shared secret).
func (k X25519Keypair) DH(peerPub []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	return k.priv.ECDH(pub)
}
