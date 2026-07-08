package dataplane_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
)

func TestNode_UpdateRevokesPeer(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	retired, err := h.node.Update(context.Background(), dataplane.NewTable(), func(ed25519.PublicKey) bool { return false })
	if err != nil || retired != 1 {
		t.Fatalf("Update: retired=%d err=%v", retired, err)
	}
	if got := h.node.Stats().Peers.Load(); got != 0 {
		t.Fatalf("peers gauge = %d after revoke", got)
	}
	if err := conn.Send(ipPacket(t, "10.42.0.2", "10.42.0.1", "revoked")); err != nil {
		t.Fatal(err)
	}
	if got := h.readKernel(t, 300*time.Millisecond); got != nil {
		t.Fatalf("revoked peer reached the TUN: % x", got)
	}
}

func TestNode_UpdateKeepsSessionAndMovesRoute(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	routes := dataplane.NewTable()
	if err := routes.Add(h.clientID.PublicKey(), netip.MustParsePrefix("10.42.0.3/32")); err != nil {
		t.Fatal(err)
	}
	keep := func(p ed25519.PublicKey) bool { return p.Equal(h.clientID.PublicKey()) }
	if retired, err := h.node.Update(context.Background(), routes, keep); err != nil || retired != 0 {
		t.Fatalf("Update: retired=%d err=%v", retired, err)
	}

	if err := conn.Send(ipPacket(t, "10.42.0.2", "10.42.0.1", "old address")); err != nil {
		t.Fatal(err)
	}
	if got := h.readKernel(t, 300*time.Millisecond); got != nil {
		t.Fatal("old address still accepted after the route moved")
	}
	want := ipPacket(t, "10.42.0.3", "10.42.0.1", "new address")
	if err := conn.Send(want); err != nil {
		t.Fatal(err)
	}
	if got := h.readKernel(t, 2*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("new address not delivered over the existing session: % x", got)
	}
}

func TestNode_UpdateAfterStopReturns(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	h.stop()
	h.wait(t)

	done := make(chan error, 1)
	go func() {
		_, err := h.node.Update(context.Background(), dataplane.NewTable(), func(ed25519.PublicKey) bool { return true })
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, dataplane.ErrStopped) {
			t.Fatalf("err = %v, want ErrStopped", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Update hung on a stopped node")
	}
}
