package crypto_test

import (
	"bytes"
	"testing"

	"github.com/aleksandrmosin/futurevpn/internal/crypto"
)

func key32(b byte) []byte {
	k := make([]byte, crypto.AEADKeySize)
	for i := range k {
		k[i] = b
	}
	return k
}

func zeroNonce() []byte { return make([]byte, crypto.AEADNonceSize) }

func TestNewAEAD_RejectsWrongKeySize(t *testing.T) {
	for _, n := range []int{0, 15, 16, 31, 33, 64} {
		if _, err := crypto.NewAEAD(make([]byte, n)); err == nil {
			t.Errorf("key size %d: expected error, got nil (suite is AES-256 only)", n)
		}
	}
}

func TestNewAEAD_Accepts32(t *testing.T) {
	if _, err := crypto.NewAEAD(key32(1)); err != nil {
		t.Fatalf("32-byte key rejected: %v", err)
	}
}

func TestAEAD_Sizes(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(1))
	if a.NonceSize() != crypto.AEADNonceSize {
		t.Errorf("NonceSize = %d, want %d", a.NonceSize(), crypto.AEADNonceSize)
	}
	if a.Overhead() != crypto.AEADTagSize {
		t.Errorf("Overhead = %d, want %d", a.Overhead(), crypto.AEADTagSize)
	}
}

func TestAEAD_RoundTrip(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	pt := []byte("the inner IP packet")
	aad := []byte("channel_tag||counter")

	ct := a.Seal(nil, zeroNonce(), pt, aad)
	if len(ct) != len(pt)+crypto.AEADTagSize {
		t.Fatalf("ciphertext len = %d, want %d", len(ct), len(pt)+crypto.AEADTagSize)
	}

	got, err := a.Open(nil, zeroNonce(), ct, aad)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, pt)
	}
}

func TestAEAD_EmptyPlaintext(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	ct := a.Seal(nil, zeroNonce(), nil, nil)
	if len(ct) != crypto.AEADTagSize {
		t.Fatalf("sealed empty len = %d, want %d (tag only)", len(ct), crypto.AEADTagSize)
	}
	got, err := a.Open(nil, zeroNonce(), ct, nil)
	if err != nil {
		t.Fatalf("Open empty failed: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(got))
	}
}

func TestAEAD_TamperCiphertextFails(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	ct := a.Seal(nil, zeroNonce(), []byte("payload"), []byte("aad"))
	ct[0] ^= 0x01
	if _, err := a.Open(nil, zeroNonce(), ct, []byte("aad")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestAEAD_TamperTagFails(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	ct := a.Seal(nil, zeroNonce(), []byte("payload"), []byte("aad"))
	ct[len(ct)-1] ^= 0x80
	if _, err := a.Open(nil, zeroNonce(), ct, []byte("aad")); err == nil {
		t.Fatal("tampered tag accepted")
	}
}

func TestAEAD_TamperAADFails(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	ct := a.Seal(nil, zeroNonce(), []byte("payload"), []byte("aad"))
	if _, err := a.Open(nil, zeroNonce(), ct, []byte("AAD")); err == nil {
		t.Fatal("ciphertext opened under wrong AAD")
	}
}

func TestAEAD_WrongKeyFails(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	b, _ := crypto.NewAEAD(key32(8))
	ct := a.Seal(nil, zeroNonce(), []byte("payload"), nil)
	if _, err := b.Open(nil, zeroNonce(), ct, nil); err == nil {
		t.Fatal("ciphertext opened under wrong key")
	}
}

// AES-GCM is deterministic: identical (key, nonce, pt, aad) yields
// identical ciphertext. ГРАНЬ/1 relies on per-packet keys with a fixed
// zero nonce, so the (key, nonce) pair is unique by construction and this
// determinism is expected and safe.
func TestAEAD_Deterministic(t *testing.T) {
	a, _ := crypto.NewAEAD(key32(7))
	c1 := a.Seal(nil, zeroNonce(), []byte("payload"), []byte("aad"))
	c2 := a.Seal(nil, zeroNonce(), []byte("payload"), []byte("aad"))
	if !bytes.Equal(c1, c2) {
		t.Fatal("AES-GCM-SIV expected to be deterministic for equal inputs")
	}
}

func BenchmarkAEAD_Seal1380(b *testing.B) {
	a, _ := crypto.NewAEAD(key32(7))
	nonce := zeroNonce()
	pt := make([]byte, 1380)
	aad := make([]byte, 16)
	dst := make([]byte, 0, len(pt)+crypto.AEADTagSize)
	b.SetBytes(int64(len(pt)))
	for b.Loop() {
		_ = a.Seal(dst, nonce, pt, aad)
	}
}
