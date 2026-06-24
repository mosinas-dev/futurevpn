package dataplane_test

import (
	"crypto/ed25519"
	"net/netip"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
)

func testPeers(t *testing.T, n int) []ed25519.PublicKey {
	t.Helper()
	peers := make([]ed25519.PublicKey, n)
	for i := range peers {
		kp, err := crypto.GenerateSignKeypair()
		if err != nil {
			t.Fatal(err)
		}
		peers[i] = kp.PublicKey()
	}
	return peers
}

func TestTable_LookupHostRoute(t *testing.T) {
	p := testPeers(t, 2)
	tbl := dataplane.NewTable()
	if err := tbl.Add(p[0], netip.MustParsePrefix("10.42.0.2/32")); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Add(p[1], netip.MustParsePrefix("10.42.0.3/32")); err != nil {
		t.Fatal(err)
	}

	got, ok := tbl.Lookup(netip.MustParseAddr("10.42.0.3"))
	if !ok || !got.Equal(p[1]) {
		t.Fatalf("lookup returned %x, ok=%v", got, ok)
	}
	if _, ok := tbl.Lookup(netip.MustParseAddr("10.42.0.9")); ok {
		t.Fatal("unrouted address resolved to a peer")
	}
}

func TestTable_LongestPrefixWins(t *testing.T) {
	p := testPeers(t, 2)
	tbl := dataplane.NewTable()
	// A site behind one peer, one host of it behind another.
	if err := tbl.Add(p[0], netip.MustParsePrefix("10.42.0.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Add(p[1], netip.MustParsePrefix("10.42.0.5/32")); err != nil {
		t.Fatal(err)
	}

	got, ok := tbl.Lookup(netip.MustParseAddr("10.42.0.5"))
	if !ok || !got.Equal(p[1]) {
		t.Fatal("host route lost to the covering subnet")
	}
	got, ok = tbl.Lookup(netip.MustParseAddr("10.42.0.6"))
	if !ok || !got.Equal(p[0]) {
		t.Fatal("subnet route did not catch the rest")
	}
}

func TestTable_Owns(t *testing.T) {
	p := testPeers(t, 2)
	tbl := dataplane.NewTable()
	if err := tbl.Add(p[0], netip.MustParsePrefix("10.42.0.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Add(p[1], netip.MustParsePrefix("10.43.0.7/32")); err != nil {
		t.Fatal(err)
	}

	if !tbl.Owns(p[0], netip.MustParseAddr("10.42.0.9")) {
		t.Fatal("peer does not own an address inside its own subnet")
	}
	// A peer forging a source address from someone else's range must not
	// pass: this is what keeps one client from impersonating another.
	if tbl.Owns(p[0], netip.MustParseAddr("10.43.0.7")) {
		t.Fatal("peer owns another peer's address")
	}
	if tbl.Owns(p[1], netip.MustParseAddr("10.42.0.9")) {
		t.Fatal("peer owns an address outside its route")
	}
}

func TestTable_MasksPrefixes(t *testing.T) {
	p := testPeers(t, 1)
	tbl := dataplane.NewTable()
	// Host bits set outside the mask are noise; the route is the network.
	if err := tbl.Add(p[0], netip.MustParsePrefix("10.42.0.77/24")); err != nil {
		t.Fatal(err)
	}
	if _, ok := tbl.Lookup(netip.MustParseAddr("10.42.0.1")); !ok {
		t.Fatal("masked prefix did not cover its network")
	}
}

func TestTable_RejectsConflict(t *testing.T) {
	p := testPeers(t, 2)
	tbl := dataplane.NewTable()
	pfx := netip.MustParsePrefix("10.42.0.2/32")
	if err := tbl.Add(p[0], pfx); err != nil {
		t.Fatal(err)
	}
	// Two peers claiming one address is a configuration error, not a race
	// to be resolved at runtime.
	if err := tbl.Add(p[1], pfx); err != dataplane.ErrRouteConflict {
		t.Fatalf("err %v, want ErrRouteConflict", err)
	}
	// The same peer re-adding its own route is harmless.
	if err := tbl.Add(p[0], pfx); err != nil {
		t.Fatalf("re-add: %v", err)
	}
}

func TestTable_RejectsInvalidInput(t *testing.T) {
	p := testPeers(t, 1)
	tbl := dataplane.NewTable()
	if err := tbl.Add(p[0], netip.Prefix{}); err != dataplane.ErrRouteInvalid {
		t.Fatalf("err %v, want ErrRouteInvalid", err)
	}
	if err := tbl.Add(nil, netip.MustParsePrefix("10.42.0.2/32")); err != dataplane.ErrRouteInvalid {
		t.Fatalf("err %v, want ErrRouteInvalid", err)
	}
}

func TestTable_V6(t *testing.T) {
	p := testPeers(t, 1)
	tbl := dataplane.NewTable()
	if err := tbl.Add(p[0], netip.MustParsePrefix("fd00::/64")); err != nil {
		t.Fatal(err)
	}
	if _, ok := tbl.Lookup(netip.MustParseAddr("fd00::9")); !ok {
		t.Fatal("v6 route did not resolve")
	}
	// Families do not blur into each other.
	if _, ok := tbl.Lookup(netip.MustParseAddr("10.42.0.1")); ok {
		t.Fatal("v4 address matched a v6 route")
	}
}
