package handshake_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
)

// pair holds a freshly generated client/server setup for tests.
type pair struct {
	clientID crypto.SignKeypair
	serverID crypto.SignKeypair
	client   *handshake.Client
	server   *handshake.Server
}

func newPair(t *testing.T) pair {
	t.Helper()
	clientID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(pub ed25519.PublicKey) bool {
		return bytes.Equal(pub, clientID.PublicKey())
	}
	return pair{
		clientID: clientID,
		serverID: serverID,
		client:   handshake.NewClient(clientID, serverID.PublicKey()),
		server:   handshake.NewServer(serverID, allowed),
	}
}

func TestHandshake_EndToEnd(t *testing.T) {
	p := newPair(t)
	now := time.Now()

	initMsg, err := p.client.Init(now)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	respondMsg, pending, err := p.server.RecvInit(initMsg, now)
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

	// Both sides must derive identical directional chain keys.
	if clientRes.ChainC2S != serverRes.ChainC2S {
		t.Error("c2s chain keys disagree")
	}
	if clientRes.ChainS2C != serverRes.ChainS2C {
		t.Error("s2c chain keys disagree")
	}
	// The two directions must differ.
	if clientRes.ChainC2S == clientRes.ChainS2C {
		t.Error("c2s and s2c are identical")
	}

	// Mutual authentication: each side learns the other's true identity.
	if !bytes.Equal(clientRes.PeerStatic, p.serverID.PublicKey()) {
		t.Error("client did not authenticate the real server identity")
	}
	if !bytes.Equal(serverRes.PeerStatic, p.clientID.PublicKey()) {
		t.Error("server did not authenticate the real client identity")
	}
}
