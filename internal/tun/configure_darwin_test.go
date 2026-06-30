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
	// A utun is point-to-point: macOS wants a destination, and pointing it
	// at ourselves keeps the whole subnet reachable through the route.
	want := [][]string{
		{"ifconfig", "gran0", "inet", "10.42.0.2/24", "10.42.0.2", "alias"},
		{"ifconfig", "gran0", "mtu", "1380"},
		{"ifconfig", "gran0", "up"},
		{"route", "-q", "-n", "add", "-inet", "10.99.0.0/16", "-interface", "gran0"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("commands:\n got %v\nwant %v", got, want)
	}
}

func TestLinkCommands_V6(t *testing.T) {
	l := testLink()
	l.Address = netip.MustParsePrefix("fd00::2/64")
	l.Routes = []netip.Prefix{netip.MustParsePrefix("fd01::/64")}
	got, err := linkCommands(l)
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	want := [][]string{
		{"ifconfig", "gran0", "inet6", "fd00::2/64", "alias"},
		{"ifconfig", "gran0", "mtu", "1380"},
		{"ifconfig", "gran0", "up"},
		{"route", "-q", "-n", "add", "-inet6", "fd01::/64", "-interface", "gran0"},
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

// The address already brings its own network route; asking for it again is
// how a tunnel fails to come up at all.
func TestLinkCommands_SkipsConnectedRoute(t *testing.T) {
	l := testLink()
	l.Routes = []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
	got, err := linkCommands(l)
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("connected route not skipped: %v", got)
	}
}
