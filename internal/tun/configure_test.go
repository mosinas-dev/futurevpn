package tun

import (
	"net/netip"
	"testing"
)

func testLink() Link {
	return Link{
		Name:    "gran0",
		Address: netip.MustParsePrefix("10.42.0.2/24"),
		MTU:     1380,
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
	}
}

func TestConfigure_RejectsIncompleteLink(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Link)
	}{
		{"no name", func(l *Link) { l.Name = "" }},
		{"no address", func(l *Link) { l.Address = netip.Prefix{} }},
		{"no mtu", func(l *Link) { l.MTU = 0 }},
		{"bad route", func(l *Link) { l.Routes = []netip.Prefix{{}} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := testLink()
			tt.mutate(&l)
			// Validation must reject before any command is run.
			if _, err := Configure(l); err != ErrConfig {
				t.Fatalf("err %v, want ErrConfig", err)
			}
		})
	}
}
