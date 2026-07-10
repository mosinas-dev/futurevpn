package tun

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPathMTU_ReadsTheOutgoingInterface(t *testing.T) {
	lookup := func(netip.Addr) (nexthop, error) { return nexthop{iface: "utun4"}, nil }
	mtuOf := func(name string) (int, error) {
		if name != "utun4" {
			t.Fatalf("asked MTU of %q", name)
		}
		return 1200, nil
	}
	iface, mtu, err := pathMTU(netip.MustParseAddr("203.0.113.10"), lookup, mtuOf)
	if err != nil {
		t.Fatal(err)
	}
	if iface != "utun4" || mtu != 1200 {
		t.Fatalf("got %s/%d, want utun4/1200", iface, mtu)
	}
}

func TestPathMTU_LookupFailure(t *testing.T) {
	lookup := func(netip.Addr) (nexthop, error) { return nexthop{}, errors.New("no route") }
	mtuOf := func(string) (int, error) { return 1500, nil }
	if _, _, err := pathMTU(netip.MustParseAddr("203.0.113.10"), lookup, mtuOf); err == nil {
		t.Fatal("lookup failure ignored")
	}
}
