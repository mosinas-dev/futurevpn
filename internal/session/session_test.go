package session_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// establish runs a real handshake and returns paired client/server sessions.
func establish(t *testing.T) (*session.Session, *session.Session) {
	t.Helper()
	clientID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	allow := func(pub ed25519.PublicKey) bool { return pub.Equal(clientID.PublicKey()) }

	c := handshake.NewClient(clientID, serverID.PublicKey())
	s := handshake.NewServer(serverID, allow)
	now := time.Now()

	initMsg, err := c.Init(now)
	if err != nil {
		t.Fatal(err)
	}
	respondMsg, pending, err := s.RecvInit(initMsg, now)
	if err != nil {
		t.Fatal(err)
	}
	confirmMsg, clientRes, err := c.RecvRespond(respondMsg)
	if err != nil {
		t.Fatal(err)
	}
	serverRes, err := pending.RecvConfirm(confirmMsg)
	if err != nil {
		t.Fatal(err)
	}
	return session.NewClientSession(clientRes), session.NewServerSession(serverRes)
}

func dataFrame(s string) []wire.Frame {
	return []wire.Frame{{Type: wire.FrameData, Payload: []byte(s)}}
}

func TestSession_BidirectionalDataFlow(t *testing.T) {
	cs, ss := establish(t)

	// client -> server (c2s)
	pkt, err := cs.Seal(dataFrame("hello server"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ss.Open(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Payload, []byte("hello server")) {
		t.Fatalf("server got %+v", got)
	}

	// server -> client (s2c)
	pkt2, err := ss.Seal(dataFrame("hello client"))
	if err != nil {
		t.Fatal(err)
	}
	got2, err := cs.Open(pkt2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got2) != 1 || !bytes.Equal(got2[0].Payload, []byte("hello client")) {
		t.Fatalf("client got %+v", got2)
	}
}

func TestSession_MultiplexedFrames(t *testing.T) {
	cs, ss := establish(t)
	frames := []wire.Frame{
		{Type: wire.FrameData, Payload: []byte("a")},
		{Type: wire.FrameKeepalive},
		{Type: wire.FrameData, Payload: []byte("b")},
	}
	pkt, err := cs.Seal(frames)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ss.Open(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1].Type != wire.FrameKeepalive {
		t.Fatalf("multiplex mismatch: %+v", got)
	}
}

func TestSession_ReplayRejected(t *testing.T) {
	cs, ss := establish(t)
	pkt, err := cs.Seal(dataFrame("once"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Open(pkt); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Open(pkt); err != session.ErrReplay {
		t.Fatalf("replay not rejected: %v", err)
	}
}

func TestSession_TamperRejected(t *testing.T) {
	cs, ss := establish(t)
	pkt, _ := cs.Seal(dataFrame("data"))
	pkt[len(pkt)-1] ^= 0x01
	if _, err := ss.Open(pkt); err == nil {
		t.Fatal("tampered packet accepted")
	}
}

// A peer must not be able to open a packet it sealed itself: send and
// receive directions use different chain keys and thus different tags.
func TestSession_WrongDirectionRejected(t *testing.T) {
	cs, _ := establish(t)
	pkt, _ := cs.Seal(dataFrame("loopback"))
	if _, err := cs.Open(pkt); err != session.ErrChannelTag {
		t.Fatalf("expected ErrChannelTag opening own packet, got %v", err)
	}
}

func TestSession_ManyPacketsInOrder(t *testing.T) {
	cs, ss := establish(t)
	for i := range 1000 {
		pkt, err := cs.Seal(dataFrame("x"))
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		if _, err := ss.Open(pkt); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
	}
}

func TestSession_Peer(t *testing.T) {
	cs, ss := establish(t)
	if len(cs.Peer()) != ed25519.PublicKeySize || len(ss.Peer()) != ed25519.PublicKeySize {
		t.Fatal("peer identity not exposed")
	}
}
