package session

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func TestPacket_RoundTrip(t *testing.T) {
	ck := chain(1)
	pt := []byte("multiplexed frames")
	pkt, err := sealPacket(ck, 0, 1, pt)
	if err != nil {
		t.Fatal(err)
	}
	gotCtr, gotPt, err := openPacket(ck, 0, pkt)
	if err != nil {
		t.Fatal(err)
	}
	if gotCtr != 1 {
		t.Errorf("counter = %d, want 1", gotCtr)
	}
	if !bytes.Equal(gotPt, pt) {
		t.Errorf("plaintext = %q, want %q", gotPt, pt)
	}
}

func TestPacket_Layout(t *testing.T) {
	ck := chain(1)
	pt := []byte("xyz")
	pkt, _ := sealPacket(ck, 2, 7, pt)
	if len(pkt) != wire.DataHeaderSize+len(pt)+crypto.AEADTagSize {
		t.Fatalf("packet len = %d, want %d", len(pkt), wire.DataHeaderSize+len(pt)+crypto.AEADTagSize)
	}
	wantTag := deriveChannelTag(ck, 2)
	if !bytes.Equal(pkt[:channelTagSize], wantTag[:]) {
		t.Error("packet does not start with the channel tag")
	}
}

func TestPacket_EmptyPlaintext(t *testing.T) {
	ck := chain(3)
	pkt, err := sealPacket(ck, 0, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, pt, err := openPacket(ck, 0, pkt)
	if err != nil {
		t.Fatal(err)
	}
	if len(pt) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(pt))
	}
}

func TestPacket_TamperCiphertextFails(t *testing.T) {
	ck := chain(1)
	pkt, _ := sealPacket(ck, 0, 1, []byte("secret"))
	pkt[len(pkt)-1] ^= 0x01
	if _, _, err := openPacket(ck, 0, pkt); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

// Rewriting the counter in the header changes both the AAD and the derived
// key, so authentication must fail.
func TestPacket_TamperCounterFails(t *testing.T) {
	ck := chain(1)
	pkt, _ := sealPacket(ck, 0, 1, []byte("secret"))
	pkt[channelTagSize] ^= 0x01 // first counter byte
	if _, _, err := openPacket(ck, 0, pkt); err == nil {
		t.Fatal("counter tamper accepted")
	}
}

func TestPacket_WrongEpochRejected(t *testing.T) {
	ck := chain(1)
	pkt, _ := sealPacket(ck, 0, 1, []byte("secret"))
	if _, _, err := openPacket(ck, 1, pkt); !errors.Is(err, ErrChannelTag) {
		t.Fatalf("expected ErrChannelTag for wrong epoch, got %v", err)
	}
}

func TestPacket_WrongChainKeyRejected(t *testing.T) {
	pkt, _ := sealPacket(chain(1), 0, 1, []byte("secret"))
	if _, _, err := openPacket(chain(2), 0, pkt); !errors.Is(err, ErrChannelTag) {
		t.Fatalf("expected ErrChannelTag for wrong chain key, got %v", err)
	}
}

func TestPacket_TruncatedRejected(t *testing.T) {
	if _, _, err := openPacket(chain(1), 0, []byte{0x00}); err == nil {
		t.Fatal("truncated packet accepted")
	}
}
