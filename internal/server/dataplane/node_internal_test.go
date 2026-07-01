package dataplane

import (
	"net/netip"
	"testing"
)

func TestRoutableSource(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"10.42.0.2", true},
		{"203.0.113.9", true},
		{"2001:db8::1", true},
		// A kernel that just brought an interface up talks to its own
		// segment: that is noise in a tunnel, not a peer lying about who
		// it is.
		{"fe80::384f:8aea:24b8:d1de", false},
		{"169.254.7.7", false},
		{"ff02::2", false},
		{"224.0.0.251", false},
		{"127.0.0.1", false},
		{"0.0.0.0", false},
		{"::", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			if got := routableSource(netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Fatalf("routableSource(%s) = %v", tt.addr, got)
			}
		})
	}
	if routableSource(netip.Addr{}) {
		t.Fatal("the zero address is routable")
	}
}
