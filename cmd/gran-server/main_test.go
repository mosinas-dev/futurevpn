package main

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
)

func testConfig(t *testing.T, peers ...config.Peer) *config.ServerConfig {
	t.Helper()
	id, err := config.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return &config.ServerConfig{
		Listen:   "0.0.0.0:51820",
		Identity: id,
		Tunnel:   config.Tunnel{Name: "gran0", Address: "10.42.0.1/24", MTU: 1380},
		Peers:    peers,
	}
}

func peerEntry(t *testing.T, addr string) config.Peer {
	t.Helper()
	id, err := config.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return config.Peer{Public: id.Public, Address: addr}
}

func TestRouteTable_LoadsEveryPeer(t *testing.T) {
	cfg := testConfig(t, peerEntry(t, "10.42.0.2"), peerEntry(t, "10.42.1.0/24"))
	table, err := routeTable(cfg)
	if err != nil {
		t.Fatalf("routeTable: %v", err)
	}
	if _, ok := table.Lookup(netip.MustParseAddr("10.42.0.2")); !ok {
		t.Fatal("host route not loaded")
	}
	if _, ok := table.Lookup(netip.MustParseAddr("10.42.1.9")); !ok {
		t.Fatal("subnet route not loaded")
	}
}

// Two peers claiming one address would silently hand the second one's
// traffic to the first, so the server refuses to start.
func TestRouteTable_RejectsOverlap(t *testing.T) {
	dup := peerEntry(t, "10.42.0.2")
	other := peerEntry(t, "10.42.0.2")
	if _, err := routeTable(testConfig(t, dup, other)); err == nil {
		t.Fatal("overlapping peer addresses accepted")
	}
}

func TestListenAddr(t *testing.T) {
	got, err := listenAddr("0.0.0.0:51820")
	if err != nil {
		t.Fatalf("listenAddr: %v", err)
	}
	if got != netip.MustParseAddrPort("0.0.0.0:51820") {
		t.Fatalf("listen on %v", got)
	}
	if _, err := listenAddr("example.com:51820"); err == nil {
		t.Fatal("a name accepted where a bind address is required")
	}
}

func TestNatSources_IncludePeerPrefixes(t *testing.T) {
	cfg := testConfig(t, peerEntry(t, "10.42.0.2"), peerEntry(t, "10.42.1.0/24"))
	got, err := natSources(netip.MustParsePrefix("10.42.0.1/24"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/24"),
		netip.MustParsePrefix("10.42.0.2/32"),
		netip.MustParsePrefix("10.42.1.0/24"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sources %v, want %v", got, want)
	}
}
