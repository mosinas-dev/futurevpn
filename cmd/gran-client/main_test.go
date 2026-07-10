package main

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
)

func TestResolveServer_LiteralAddress(t *testing.T) {
	got, err := resolveServer("203.0.113.10:51820")
	if err != nil {
		t.Fatalf("resolveServer: %v", err)
	}
	if got != netip.MustParseAddrPort("203.0.113.10:51820") {
		t.Fatalf("resolved to %v", got)
	}
}

// A server is usually written down as a name, so the client resolves it
// before dialling.
func TestResolveServer_Name(t *testing.T) {
	got, err := resolveServer("localhost:51820")
	if err != nil {
		t.Skipf("no local name resolution here: %v", err)
	}
	if got.Port() != 51820 || !got.Addr().IsLoopback() {
		t.Fatalf("localhost resolved to %v", got)
	}
}

func TestResolveServer_Rejects(t *testing.T) {
	for _, s := range []string{"", "203.0.113.10", "203.0.113.10:0", "203.0.113.10:notaport"} {
		if _, err := resolveServer(s); err == nil {
			t.Fatalf("accepted %q as a server address", s)
		}
	}
}

func TestTunnelMTU_ShrinksInsideAnotherTunnel(t *testing.T) {
	path := func(netip.Addr) (string, int, error) { return "utun4", 1200, nil }
	got := tunnelMTU(1380, netip.MustParseAddr("203.0.113.10"), path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got != 1137 {
		t.Fatalf("mtu %d, want 1137", got)
	}
}

func TestTunnelMTU_KeepsConfiguredWhenPathUnknown(t *testing.T) {
	path := func(netip.Addr) (string, int, error) { return "", 0, errors.New("unsupported") }
	got := tunnelMTU(1380, netip.MustParseAddr("203.0.113.10"), path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got != 1380 {
		t.Fatalf("mtu %d, want 1380", got)
	}
}
