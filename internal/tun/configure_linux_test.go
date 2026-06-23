package tun

import (
	"net/netip"
	"slices"
	"testing"
)

func TestLinkCommands_V4(t *testing.T) {
	got, err := linkCommands(testLink())
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	want := [][]string{
		{"ip", "link", "set", "dev", "gran0", "mtu", "1380"},
		{"ip", "link", "set", "dev", "gran0", "up"},
		{"ip", "addr", "add", "10.42.0.2/24", "dev", "gran0"},
		{"ip", "route", "add", "10.42.0.0/24", "dev", "gran0"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("commands:\n got %v\nwant %v", got, want)
	}
}

// iproute2 takes the address family from the prefix itself, so v6 needs no
// separate spelling.
func TestLinkCommands_V6(t *testing.T) {
	l := testLink()
	l.Address = netip.MustParsePrefix("fd00::2/64")
	l.Routes = []netip.Prefix{netip.MustParsePrefix("fd00::/64")}
	got, err := linkCommands(l)
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	want := [][]string{
		{"ip", "link", "set", "dev", "gran0", "mtu", "1380"},
		{"ip", "link", "set", "dev", "gran0", "up"},
		{"ip", "addr", "add", "fd00::2/64", "dev", "gran0"},
		{"ip", "route", "add", "fd00::/64", "dev", "gran0"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("commands:\n got %v\nwant %v", got, want)
	}
}

func TestLinkCommands_NoRoutes(t *testing.T) {
	l := testLink()
	l.Routes = nil
	got, err := linkCommands(l)
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected only addressing commands, got %v", got)
	}
}
