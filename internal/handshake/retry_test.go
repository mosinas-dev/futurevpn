package handshake_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func TestRetry_CarriesSolutionAndKeepsEphemerals(t *testing.T) {
	p := newPair(t)
	now := time.Now()

	first, err := p.client.Init(now)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	firstMsg, err := wire.DecodeInit(first)
	if err != nil {
		t.Fatal(err)
	}
	if p.client.NonceC() != firstMsg.NonceC {
		t.Fatal("NonceC does not match the emitted INIT")
	}

	sol := [wire.PowSolSize]byte{1, 2, 3, 4, 5, 6, 7, 8}
	second, err := p.client.Retry(sol, now.Add(time.Second))
	if err != nil {
		t.Fatalf("Retry: %v", err)
	}
	secondMsg, err := wire.DecodeInit(second)
	if err != nil {
		t.Fatal(err)
	}
	if secondMsg.PowSol != sol {
		t.Fatalf("PowSol = %x, want %x", secondMsg.PowSol, sol)
	}
	// The retry re-sends the same nonce and ephemerals: the solution was
	// mined against nonce_c, and no key material was consumed yet.
	if secondMsg.NonceC != firstMsg.NonceC {
		t.Fatal("retry changed nonce_c")
	}
	if secondMsg.EphDH != firstMsg.EphDH {
		t.Fatal("retry changed the X25519 ephemeral")
	}
	if secondMsg.EphMLKEM != firstMsg.EphMLKEM {
		t.Fatal("retry changed the ML-KEM ephemeral")
	}
	if secondMsg.Timestamp == firstMsg.Timestamp {
		t.Fatal("retry kept a stale timestamp")
	}
}

func TestRetry_HandshakeCompletesOnRetriedInit(t *testing.T) {
	p := newPair(t)
	now := time.Now()

	if _, err := p.client.Init(now); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// The first INIT was answered with a CHALLENGE and never mixed into the
	// server transcript; the handshake must complete cleanly on the retry.
	sol := [wire.PowSolSize]byte{0xAA, 0xBB}
	retried, err := p.client.Retry(sol, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("Retry: %v", err)
	}

	respondMsg, pending, err := p.server.RecvInit(retried, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("RecvInit: %v", err)
	}
	confirmMsg, clientRes, err := p.client.RecvRespond(respondMsg)
	if err != nil {
		t.Fatalf("RecvRespond: %v", err)
	}
	serverRes, err := pending.RecvConfirm(confirmMsg)
	if err != nil {
		t.Fatalf("RecvConfirm: %v", err)
	}
	if clientRes.ChainC2S != serverRes.ChainC2S || clientRes.ChainS2C != serverRes.ChainS2C {
		t.Fatal("chain keys diverge after a retried handshake")
	}
	if !bytes.Equal(serverRes.PeerStatic, p.clientID.PublicKey()) {
		t.Fatal("server authenticated the wrong client identity")
	}
}

func TestRetry_BeforeInitFails(t *testing.T) {
	p := newPair(t)
	if _, err := p.client.Retry([wire.PowSolSize]byte{1}, time.Now()); err == nil {
		t.Fatal("Retry before Init must fail")
	}
}
