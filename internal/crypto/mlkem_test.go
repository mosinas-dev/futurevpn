package crypto_test

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

func seed64(b byte) []byte {
	s := make([]byte, crypto.MLKEMSeedSize)
	for i := range s {
		s[i] = b
	}
	return s
}

func TestMLKEM_Sizes(t *testing.T) {
	k, _ := crypto.MLKEMFromSeed(seed64(1))
	if len(k.EncapsulationKey()) != crypto.MLKEMEncapKeySize {
		t.Fatalf("encap key len = %d, want %d", len(k.EncapsulationKey()), crypto.MLKEMEncapKeySize)
	}
	ss, ct, err := crypto.MLKEMEncapsulate(k.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != crypto.MLKEMCiphertextSize {
		t.Errorf("ciphertext len = %d, want %d", len(ct), crypto.MLKEMCiphertextSize)
	}
	if len(ss) != crypto.MLKEMSharedKeySize {
		t.Errorf("shared key len = %d, want %d", len(ss), crypto.MLKEMSharedKeySize)
	}
}

func TestMLKEM_EncapDecap_RoundTrip(t *testing.T) {
	k, _ := crypto.MLKEMFromSeed(seed64(2))
	ssEnc, ct, err := crypto.MLKEMEncapsulate(k.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	ssDec, err := k.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatalf("shared secret mismatch: %x vs %x", ssEnc, ssDec)
	}
}

func TestMLKEMFromSeed_Deterministic(t *testing.T) {
	a, _ := crypto.MLKEMFromSeed(seed64(3))
	b, _ := crypto.MLKEMFromSeed(seed64(3))
	if !bytes.Equal(a.EncapsulationKey(), b.EncapsulationKey()) {
		t.Fatal("same seed produced different encapsulation keys")
	}
}

func TestMLKEMFromSeed_RejectsBadLen(t *testing.T) {
	for _, n := range []int{0, 32, 63, 65} {
		if _, err := crypto.MLKEMFromSeed(make([]byte, n)); err == nil {
			t.Errorf("seed len %d: expected error", n)
		}
	}
}

func TestMLKEMEncapsulate_RejectsBadKey(t *testing.T) {
	if _, _, err := crypto.MLKEMEncapsulate(make([]byte, 10)); err == nil {
		t.Fatal("encapsulate accepted malformed encapsulation key")
	}
}

func TestMLKEM_Decapsulate_RejectsBadCiphertextLen(t *testing.T) {
	k, _ := crypto.MLKEMFromSeed(seed64(4))
	if _, err := k.Decapsulate(make([]byte, 10)); err == nil {
		t.Fatal("decapsulate accepted wrong-length ciphertext")
	}
}

// ML-KEM uses implicit rejection: decapsulating a ciphertext that was
// encapsulated to a different key returns a pseudorandom shared key (no
// error), which must not equal the encapsulator's shared key.
func TestMLKEM_WrongKeyImplicitRejection(t *testing.T) {
	a, _ := crypto.MLKEMFromSeed(seed64(5))
	b, _ := crypto.MLKEMFromSeed(seed64(6))
	ssEnc, ct, err := crypto.MLKEMEncapsulate(a.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	ssWrong, err := b.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulate errored instead of implicit rejection: %v", err)
	}
	if bytes.Equal(ssEnc, ssWrong) {
		t.Fatal("wrong-key decapsulation recovered the shared secret")
	}
}

func TestGenerateMLKEM_Unique(t *testing.T) {
	a, err := crypto.GenerateMLKEM()
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.GenerateMLKEM()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.EncapsulationKey(), b.EncapsulationKey()) {
		t.Fatal("two generated keypairs collided")
	}
}
