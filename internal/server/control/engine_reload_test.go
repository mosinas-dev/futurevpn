package control_test

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/session"
)

func only(keys ...ed25519.PublicKey) handshake.Authorizer {
	return func(pub ed25519.PublicKey) bool {
		for _, k := range keys {
			if pub.Equal(k) {
				return true
			}
		}
		return false
	}
}

// reloadHarness admits the harness client and a second one, kept.
func reloadHarness(t *testing.T) (harness, harness) {
	t.Helper()
	h := newHarness(t, true)
	keptID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	h.eng.SetAuthorizer(only(h.clientID.PublicKey(), keptID.PublicKey()))
	kept := harness{clientID: keptID, serverID: h.serverID, eng: h.eng}
	return h, kept
}

func TestEngine_ReloadRetiresRevokedPeer(t *testing.T) {
	revoked, kept := reloadHarness(t)
	revokedAddr := netip.MustParseAddrPort("198.51.100.7:1111")
	keptAddr := netip.MustParseAddrPort("198.51.100.8:2222")
	rs := revoked.connect(t, revokedAddr)
	ks := kept.connect(t, keptAddr)

	if n := revoked.eng.SetAuthorizer(only(kept.clientID.PublicKey())); n != 1 {
		t.Fatalf("retired %d peers, want 1", n)
	}
	if sendData(t, revoked, rs, revokedAddr, "after revoke") {
		t.Fatal("revoked session still delivers")
	}
	if _, ok, _ := revoked.eng.SealFor(revoked.clientID.PublicKey(), []byte("x")); ok {
		t.Fatal("SealFor still finds the revoked peer")
	}
	if !sendData(t, kept, ks, keptAddr, "still here") {
		t.Fatal("kept peer lost its session")
	}
	revoked.connect(t, revokedAddr)
	if revoked.eng.Peers() != 1 {
		t.Fatalf("revoked key handshook again: %d peers", revoked.eng.Peers())
	}
}

// A handshake started before the reload must not finish with the old rules.
func TestEngine_ReloadRevokesPendingHandshake(t *testing.T) {
	revoked, kept := reloadHarness(t)
	addr := netip.MustParseAddrPort("198.51.100.7:1111")

	c := handshake.NewClient(revoked.clientID, revoked.serverID.PublicKey())
	initMsg, err := c.Init(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := revoked.eng.Handle(initMsg, addr)
	if err != nil || len(out) != 1 {
		t.Fatalf("INIT: out=%v err=%v", out, err)
	}
	confirmMsg, res, err := c.RecvRespond(out[0].Packet)
	if err != nil {
		t.Fatal(err)
	}

	revoked.eng.SetAuthorizer(only(kept.clientID.PublicKey()))

	if _, _, err := revoked.eng.Handle(confirmMsg, addr); err != nil {
		t.Fatal(err)
	}
	if revoked.eng.Peers() != 0 {
		t.Fatal("pending handshake completed after its key was revoked")
	}
	s := session.NewClientSession(res, revoked.clientID.PublicKey())
	if sendData(t, revoked, s, addr, "sneaked in") {
		t.Fatal("revoked client delivers through a pending handshake")
	}
}
