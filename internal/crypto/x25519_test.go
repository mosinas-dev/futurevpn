package crypto_test

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

func TestX25519_PublicKeySize(t *testing.T) {
	k, _ := crypto.X25519FromSeed(seed32(1))
	if len(k.PublicKey()) != crypto.X25519KeySize {
		t.Fatalf("public key len = %d, want %d", len(k.PublicKey()), crypto.X25519KeySize)
	}
}

// The defining property of Diffie-Hellman: both parties derive the same
// shared secret from their own private and the other's public key.
func TestX25519_SharedAgreement(t *testing.T) {
	a, _ := crypto.X25519FromSeed(seed32(1))
	b, _ := crypto.X25519FromSeed(seed32(2))

	ab, err := a.DH(b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ba, err := b.DH(a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, ba) {
		t.Fatalf("DH disagreement: %x vs %x", ab, ba)
	}
	if len(ab) != crypto.X25519KeySize {
		t.Fatalf("shared secret len = %d, want %d", len(ab), crypto.X25519KeySize)
	}
}

func TestX25519FromSeed_Deterministic(t *testing.T) {
	a, _ := crypto.X25519FromSeed(seed32(9))
	b, _ := crypto.X25519FromSeed(seed32(9))
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("same seed produced different public keys")
	}
}

func TestX25519FromSeed_RejectsBadLen(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := crypto.X25519FromSeed(make([]byte, n)); err == nil {
			t.Errorf("seed len %d: expected error", n)
		}
	}
}

func TestX25519_DH_RejectsBadPeerLen(t *testing.T) {
	a, _ := crypto.X25519FromSeed(seed32(1))
	if _, err := a.DH(make([]byte, 10)); err == nil {
		t.Fatal("DH accepted short peer public key")
	}
}

// A low-order peer point (all zeros) yields a zero shared secret and must
// be rejected rather than silently producing a weak key.
func TestX25519_DH_RejectsLowOrderPoint(t *testing.T) {
	a, _ := crypto.X25519FromSeed(seed32(1))
	if _, err := a.DH(make([]byte, crypto.X25519KeySize)); err == nil {
		t.Fatal("DH accepted low-order (all-zero) peer point")
	}
}

func TestGenerateX25519_Unique(t *testing.T) {
	a, err := crypto.GenerateX25519()
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.GenerateX25519()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("two generated keypairs collided")
	}
}
