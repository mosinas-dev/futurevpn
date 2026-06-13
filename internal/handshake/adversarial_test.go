package handshake_test

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
)

// runToRespond drives Init -> RecvInit and returns the RESPOND bytes and
// pending state, failing the test on protocol errors.
func runToRespond(t *testing.T, p pair, now time.Time) ([]byte, *handshake.ServerPending) {
	t.Helper()
	initMsg, err := p.client.Init(now)
	if err != nil {
		t.Fatal(err)
	}
	respondMsg, pending, err := p.server.RecvInit(initMsg, now)
	if err != nil {
		t.Fatal(err)
	}
	return respondMsg, pending
}

// A client expecting a different server identity must reject RESPOND even
// though the cryptographic agreement itself succeeds (the server proved a
// real but wrong identity).
func TestHandshake_RejectsWrongServerIdentity(t *testing.T) {
	p := newPair(t)
	wrong, _ := crypto.GenerateSignKeypair()
	p.client = handshake.NewClient(p.clientID, wrong.PublicKey())

	respondMsg, _ := runToRespond(t, p, time.Now())
	if _, _, err := p.client.RecvRespond(respondMsg); !errors.Is(err, handshake.ErrServerIdentity) {
		t.Fatalf("expected ErrServerIdentity, got %v", err)
	}
}

// An authenticated but unauthorized client must be rejected at CONFIRM.
func TestHandshake_RejectsUnauthorizedClient(t *testing.T) {
	p := newPair(t)
	// Server admits only some other identity, not this client.
	other, _ := crypto.GenerateSignKeypair()
	p.server = handshake.NewServer(p.serverID, func(pub ed25519.PublicKey) bool {
		return pub.Equal(other.PublicKey())
	})

	respondMsg, pending := runToRespond(t, p, time.Now())
	confirmMsg, _, err := p.client.RecvRespond(respondMsg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pending.RecvConfirm(confirmMsg); !errors.Is(err, handshake.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}

func TestHandshake_RejectsStaleInit(t *testing.T) {
	p := newPair(t)
	t0 := time.Now()
	initMsg, err := p.client.Init(t0)
	if err != nil {
		t.Fatal(err)
	}
	// Server clock is 10 minutes ahead of the INIT timestamp.
	if _, _, err := p.server.RecvInit(initMsg, t0.Add(10*time.Minute)); !errors.Is(err, handshake.ErrStaleInit) {
		t.Fatalf("expected ErrStaleInit, got %v", err)
	}
}

// Flipping any byte of RESPOND must break authentication at the client.
func TestHandshake_RejectsTamperedRespond(t *testing.T) {
	p := newPair(t)
	respondMsg, _ := runToRespond(t, p, time.Now())

	tampered := make([]byte, len(respondMsg))
	copy(tampered, respondMsg)
	tampered[len(tampered)-1] ^= 0x01 // last byte of enc_sig_id tag

	if _, res, err := p.client.RecvRespond(tampered); err == nil || res != nil {
		t.Fatalf("tampered RESPOND accepted (err=%v)", err)
	}
}

// An on-path modification of INIT desynchronizes the transcript: the client
// derived its keys from the original INIT, so the server's RESPOND fails to
// authenticate at the client.
func TestHandshake_RejectsModifiedInitInFlight(t *testing.T) {
	p := newPair(t)
	now := time.Now()
	initMsg, err := p.client.Init(now)
	if err != nil {
		t.Fatal(err)
	}
	// Attacker flips a byte of the client ephemeral before the server sees
	// it. Offset 36 = header(4)+nonce(16)+pow(16), the first EphDH byte.
	const offsetEphDH = 36
	modified := make([]byte, len(initMsg))
	copy(modified, initMsg)
	modified[offsetEphDH] ^= 0x01

	respondMsg, _, err := p.server.RecvInit(modified, now)
	if err != nil {
		// Some flips break decapsulation outright; that is also a rejection.
		return
	}
	if _, res, err := p.client.RecvRespond(respondMsg); err == nil || res != nil {
		t.Fatalf("client accepted RESPOND after INIT was modified in flight (err=%v)", err)
	}
}

func TestHandshake_RejectsTamperedConfirm(t *testing.T) {
	p := newPair(t)
	respondMsg, pending := runToRespond(t, p, time.Now())
	confirmMsg, _, err := p.client.RecvRespond(respondMsg)
	if err != nil {
		t.Fatal(err)
	}
	confirmMsg[len(confirmMsg)-1] ^= 0x01
	if _, err := pending.RecvConfirm(confirmMsg); err == nil {
		t.Fatal("tampered CONFIRM accepted")
	}
}
