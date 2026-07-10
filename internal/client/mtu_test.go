package client

import (
	"net/netip"
	"testing"
)

func TestInnerMTU(t *testing.T) {
	v4 := netip.MustParseAddr("203.0.113.10")
	v6 := netip.MustParseAddr("2001:db8::10")
	tests := []struct {
		name           string
		ceiling, outer int
		server         netip.Addr
		want           int
	}{
		{"plain ethernet keeps the configured value", 1380, 1500, v4, 1380},
		{"inside another tunnel shrinks to fit", 1380, 1200, v4, 1200 - 20 - 8 - 35},
		{"an ipv6 server costs a longer header", 1380, 1200, v6, 1200 - 40 - 8 - 35},
		{"never below the ipv4 minimum", 1380, 600, v4, 576},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := InnerMTU(tt.ceiling, tt.outer, tt.server); got != tt.want {
				t.Fatalf("InnerMTU(%d, %d, %v) = %d, want %d", tt.ceiling, tt.outer, tt.server, got, tt.want)
			}
		})
	}
}
