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
		{"route", "-q", "-n", "add", "-inet", "10.42.0.0/24", "-interface", "gran0"},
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

// Unlike Linux, a utun address pointed at itself installs only a host
// route, so the tunnel subnet needs its own.
func TestLinkCommands_RoutesOwnSubnet(t *testing.T) {
	for _, routes := range [][]netip.Prefix{nil, {netip.MustParsePrefix("10.42.0.0/24")}} {
		l := testLink()
		l.Routes = routes
		got, err := linkCommands(l)
		if err != nil {
			t.Fatalf("linkCommands: %v", err)
		}
		want := [][]string{
			{"ifconfig", "gran0", "inet", "10.42.0.2/24", "10.42.0.2", "alias"},
			{"ifconfig", "gran0", "mtu", "1380"},
			{"ifconfig", "gran0", "up"},
			{"route", "-q", "-n", "add", "-inet", "10.42.0.0/24", "-interface", "gran0"},
		}
		if !slices.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("routes %v:\n got %v\nwant %v", routes, got, want)
		}
	}
}

func TestLinkCommands_HostAddressNeedsNoSubnetRoute(t *testing.T) {
	l := testLink()
	l.Address = netip.MustParsePrefix("10.42.0.2/32")
	l.Routes = nil
	got, err := linkCommands(l)
	if err != nil {
		t.Fatalf("linkCommands: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected only addressing commands, got %v", got)
	}
}
