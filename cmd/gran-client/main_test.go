package main

import (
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
