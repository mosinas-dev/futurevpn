package handshake

import (
	"bytes"
	"testing"
)

func b32(seed byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = seed + byte(i)
	}
	return s
}

func TestDeriveRoot_Deterministic(t *testing.T) {
	a := deriveRoot(b32(1), b32(2), b32(3))
	b := deriveRoot(b32(1), b32(2), b32(3))
	if !bytes.Equal(a, b) {
		t.Fatal("deriveRoot not deterministic")
	}
	if len(a) != 32 {
		t.Fatalf("RK len = %d, want 32", len(a))
	}
}

// RK must depend on every input independently.
func TestDeriveRoot_DependsOnEachInput(t *testing.T) {
	base := deriveRoot(b32(1), b32(2), b32(3))
	if bytes.Equal(base, deriveRoot(b32(9), b32(2), b32(3))) {
		t.Error("RK ignores ss_mlkem")
	}
	if bytes.Equal(base, deriveRoot(b32(1), b32(9), b32(3))) {
		t.Error("RK ignores ss_dh")
	}
	if bytes.Equal(base, deriveRoot(b32(1), b32(2), b32(9))) {
		t.Error("RK ignores transcript")
	}
}

func TestDeriveHandshakeKeys_SeparatedAndDeterministic(t *testing.T) {
	rk := b32(7)
	s1, c1 := deriveHandshakeKeys(rk)
	s2, c2 := deriveHandshakeKeys(rk)
	if !bytes.Equal(s1, s2) || !bytes.Equal(c1, c2) {
		t.Fatal("handshake keys not deterministic")
	}
	if bytes.Equal(s1, c1) {
		t.Fatal("server and client handshake keys collide")
	}
	if bytes.Equal(s1, rk) || bytes.Equal(c1, rk) {
		t.Fatal("handshake key equals root key")
	}
	if len(s1) != 32 || len(c1) != 32 {
		t.Fatal("handshake key wrong length")
	}
}

func TestDeriveTrafficKeys_SeparatedAndDeterministic(t *testing.T) {
	rk, tc := b32(7), b32(8)
	c2s1, s2c1 := deriveTrafficKeys(rk, tc)
	c2s2, s2c2 := deriveTrafficKeys(rk, tc)
	if !bytes.Equal(c2s1, c2s2) || !bytes.Equal(s2c1, s2c2) {
		t.Fatal("traffic keys not deterministic")
	}
	if bytes.Equal(c2s1, s2c1) {
		t.Fatal("c2s and s2c collide")
	}
	if len(c2s1) != 32 || len(s2c1) != 32 {
		t.Fatal("traffic key wrong length")
	}
}

// Traffic keys must be bound to the final transcript, so a different
// confirm transcript yields different keys (forward secrecy / binding).
func TestDeriveTrafficKeys_BoundToTranscript(t *testing.T) {
	rk := b32(7)
	c2sA, s2cA := deriveTrafficKeys(rk, b32(8))
	c2sB, s2cB := deriveTrafficKeys(rk, b32(9))
	if bytes.Equal(c2sA, c2sB) || bytes.Equal(s2cA, s2cB) {
		t.Fatal("traffic keys not bound to the confirm transcript")
	}
}

// Handshake keys and traffic keys must not overlap even with the same RK.
func TestKeySchedule_NoCrossDomainCollision(t *testing.T) {
	rk := b32(7)
	hsS, hsC := deriveHandshakeKeys(rk)
	c2s, s2c := deriveTrafficKeys(rk, b32(8))
	for _, pair := range [][2][]byte{
		{hsS, c2s}, {hsS, s2c}, {hsC, c2s}, {hsC, s2c},
	} {
		if bytes.Equal(pair[0], pair[1]) {
			t.Fatal("handshake and traffic keys collide across domains")
		}
	}
}
