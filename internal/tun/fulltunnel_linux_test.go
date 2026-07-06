package tun

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseNexthop_Gateway(t *testing.T) {
	got, err := parseNexthop("203.0.113.10 via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0 \n    cache \n")
	if err != nil {
		t.Fatal(err)
	}
	want := nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "eth0"}
	if got != want {
		t.Fatalf("nexthop %+v, want %+v", got, want)
	}
}

func TestParseNexthop_OnLink(t *testing.T) {
	got, err := parseNexthop("192.168.1.20 dev eth0 src 192.168.1.5 uid 0 \n    cache \n")
	if err != nil {
		t.Fatal(err)
	}
	if got.gateway.IsValid() || got.iface != "eth0" {
		t.Fatalf("nexthop %+v", got)
	}
}

func TestParseNexthop_Garbage(t *testing.T) {
	if _, err := parseNexthop("RTNETLINK answers: Network is unreachable\n"); err == nil {
		t.Fatal("no route parsed as a route")
	}
}

func TestBypassStep(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.10")
	s := bypassStep(server, nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "eth0"})
	if want := []string{"ip", "route", "replace", "203.0.113.10/32", "via", "192.168.1.1", "dev", "eth0"}; !slices.Equal(s.do.args, want) {
		t.Fatalf("do %v, want %v", s.do.args, want)
	}
	if want := []string{"ip", "route", "del", "203.0.113.10/32"}; !slices.Equal(s.undo.args, want) {
		t.Fatalf("undo %v, want %v", s.undo.args, want)
	}
}

func TestDNSStep_Unsupported(t *testing.T) {
	l := testLink()
	l.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	if _, err := dnsStep(l); err == nil {
		t.Fatal("dns on linux silently ignored")
	}
}
