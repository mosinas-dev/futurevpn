package crypto_test

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

func seed32(b byte) []byte {
	s := make([]byte, crypto.SignSeedSize)
	for i := range s {
		s[i] = b
	}
	return s
}

func TestSignKeypairFromSeed_Deterministic(t *testing.T) {
	a, err := crypto.SignKeypairFromSeed(seed32(3))
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.SignKeypairFromSeed(seed32(3))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("same seed produced different public keys")
	}
	msg := []byte("transcript hash")
	if !bytes.Equal(a.Sign(msg), b.Sign(msg)) {
		t.Fatal("same seed produced different signatures")
	}
}

func TestSignKeypairFromSeed_RejectsBadSeedLen(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := crypto.SignKeypairFromSeed(make([]byte, n)); err == nil {
			t.Errorf("seed len %d: expected error", n)
		}
	}
}

func TestSign_Verify_RoundTrip(t *testing.T) {
	k, _ := crypto.SignKeypairFromSeed(seed32(5))
	msg := []byte("authenticate me")
	sig := k.Sign(msg)
	if len(sig) != crypto.SignatureSize {
		t.Fatalf("signature len = %d, want %d", len(sig), crypto.SignatureSize)
	}
	if !crypto.Verify(k.PublicKey(), msg, sig) {
		t.Fatal("valid signature rejected")
	}
}

func TestVerify_RejectsTamperedMessage(t *testing.T) {
	k, _ := crypto.SignKeypairFromSeed(seed32(5))
	sig := k.Sign([]byte("original"))
	if crypto.Verify(k.PublicKey(), []byte("modified"), sig) {
		t.Fatal("signature verified over wrong message")
	}
}

func TestVerify_RejectsTamperedSignature(t *testing.T) {
	k, _ := crypto.SignKeypairFromSeed(seed32(5))
	msg := []byte("original")
	sig := k.Sign(msg)
	sig[0] ^= 0x01
	if crypto.Verify(k.PublicKey(), msg, sig) {
		t.Fatal("tampered signature verified")
	}
}

func TestVerify_RejectsWrongKey(t *testing.T) {
	a, _ := crypto.SignKeypairFromSeed(seed32(5))
	b, _ := crypto.SignKeypairFromSeed(seed32(6))
	msg := []byte("original")
	sig := a.Sign(msg)
	if crypto.Verify(b.PublicKey(), msg, sig) {
		t.Fatal("signature verified under wrong public key")
	}
}

// Verify must reject malformed public keys and signatures by returning
// false, never by panicking — these values arrive from untrusted config
// and wire input.
func TestVerify_RejectsMalformedInputsWithoutPanic(t *testing.T) {
	k, _ := crypto.SignKeypairFromSeed(seed32(5))
	msg := []byte("m")
	sig := k.Sign(msg)
	if crypto.Verify(make([]byte, 10), msg, sig) {
		t.Fatal("verified with short public key")
	}
	if crypto.Verify(k.PublicKey(), msg, make([]byte, 10)) {
		t.Fatal("verified with short signature")
	}
}

func TestGenerateSignKeypair_Unique(t *testing.T) {
	a, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("two generated keypairs collided")
	}
}

func TestSignKeypair_SeedReturnsOriginal(t *testing.T) {
	k, err := crypto.SignKeypairFromSeed(seed32(11))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Seed(), seed32(11)) {
		t.Fatalf("Seed = %x, want %x", k.Seed(), seed32(11))
	}
}

// A generated keypair's seed must reconstruct the same identity — this is
// what lets keygen persist an identity and config reload it.
func TestSignKeypair_GeneratedSeedReconstructs(t *testing.T) {
	k, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Seed()) != crypto.SignSeedSize {
		t.Fatalf("seed len = %d, want %d", len(k.Seed()), crypto.SignSeedSize)
	}
	k2, err := crypto.SignKeypairFromSeed(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.PublicKey(), k2.PublicKey()) {
		t.Fatal("seed did not reconstruct the same public key")
	}
}
