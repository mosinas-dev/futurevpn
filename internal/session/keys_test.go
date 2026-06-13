package session

import (
	"bytes"
	"testing"
)

func chain(seed byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = seed + byte(i)
	}
	return s
}

func TestDeriveChannelTag_Deterministic(t *testing.T) {
	a := deriveChannelTag(chain(1), 0)
	b := deriveChannelTag(chain(1), 0)
	if a != b {
		t.Fatal("channel tag not deterministic")
	}
}

func TestDeriveChannelTag_DependsOnChainKeyAndEpoch(t *testing.T) {
	base := deriveChannelTag(chain(1), 0)
	if base == deriveChannelTag(chain(2), 0) {
		t.Error("tag ignores chain key")
	}
	if base == deriveChannelTag(chain(1), 1) {
		t.Error("tag ignores epoch")
	}
}

// The per-packet key must change with every counter value — this is what
// makes a fixed zero nonce safe.
func TestDerivePacketKey_UniquePerCounter(t *testing.T) {
	seen := map[[32]byte]uint32{}
	ck := chain(7)
	for n := uint32(0); n < 1000; n++ {
		k := derivePacketKey(ck, n)
		if prev, dup := seen[k]; dup {
			t.Fatalf("packet key collision for counters %d and %d", prev, n)
		}
		seen[k] = n
	}
}

func TestDerivePacketKey_DependsOnChainKey(t *testing.T) {
	if derivePacketKey(chain(1), 5) == derivePacketKey(chain(2), 5) {
		t.Fatal("packet key ignores chain key")
	}
}

// Channel tag and packet key are domain-separated even at the same inputs.
func TestKeys_TagAndPacketKeyDomainSeparated(t *testing.T) {
	ck := chain(3)
	tag := deriveChannelTag(ck, 4)
	key := derivePacketKey(ck, 4)
	if bytes.Equal(tag[:], key[:len(tag)]) {
		t.Fatal("channel tag prefixes the packet key; missing domain separation")
	}
}

func TestDeriveNextChainKey_AdvancesAndBindsSecret(t *testing.T) {
	ck := chain(1)
	ds := chain(9)
	next := deriveNextChainKey(ck, ds, 1)
	if bytes.Equal(next[:], ck) {
		t.Fatal("next chain key equals previous")
	}
	// Different epoch-DH secret -> different next chain key.
	if next == deriveNextChainKey(ck, chain(10), 1) {
		t.Fatal("next chain key ignores the epoch DH secret")
	}
	// Different epoch number -> different next chain key.
	if next == deriveNextChainKey(ck, ds, 2) {
		t.Fatal("next chain key ignores the epoch number")
	}
}

func TestKeys_Sizes(t *testing.T) {
	if len(deriveChannelTag(chain(1), 0)) != channelTagSize {
		t.Fatalf("channel tag size wrong")
	}
	if len(derivePacketKey(chain(1), 0)) != packetKeySize {
		t.Fatalf("packet key size wrong")
	}
}
