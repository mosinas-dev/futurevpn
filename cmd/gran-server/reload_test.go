package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"gopkg.in/yaml.v3"
)

func writeConfig(t *testing.T, cfg *config.ServerConfig) string {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func parsedConfig(t *testing.T, peers ...config.Peer) *config.ServerConfig {
	t.Helper()
	cfg, err := config.LoadServerConfig(writeConfig(t, testConfig(t, peers...)))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLoadPeers_NewPeerSet(t *testing.T) {
	kept, added := peerEntry(t, "10.42.0.2"), peerEntry(t, "10.42.0.3")
	running := parsedConfig(t, kept, peerEntry(t, "10.42.0.4"))
	next := *running
	next.Peers = []config.Peer{kept, added}

	set, warnings, err := loadPeers(writeConfig(t, &next), running, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings %v", warnings)
	}
	addedKey, _ := config.ParsePublicKey(added.Public)
	if !set.authorized(addedKey) {
		t.Fatal("added peer not admitted")
	}
	if peer, ok := set.routes.Lookup(netip.MustParseAddr("10.42.0.3")); !ok || !peer.Equal(addedKey) {
		t.Fatal("added peer not routed")
	}
	if _, ok := set.routes.Lookup(netip.MustParseAddr("10.42.0.4")); ok {
		t.Fatal("removed peer still routed")
	}
}

func TestLoadPeers_RejectsBadFile(t *testing.T) {
	running := parsedConfig(t, peerEntry(t, "10.42.0.2"))
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte("peers: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadPeers(path, running, nil); err == nil {
		t.Fatal("broken file accepted")
	}

	dup := peerEntry(t, "10.42.0.9")
	next := *running
	next.Peers = []config.Peer{dup, peerEntry(t, "10.42.0.9")}
	if _, _, err := loadPeers(writeConfig(t, &next), running, nil); err == nil {
		t.Fatal("overlapping peers accepted")
	}
}

func TestLoadPeers_WarnsAboutRestartOnlyChanges(t *testing.T) {
	running := parsedConfig(t, peerEntry(t, "10.42.0.2"))
	next := *running
	next.Listen = "0.0.0.0:51821"
	next.PoW.Difficulty = 20

	_, warnings, err := loadPeers(writeConfig(t, &next), running, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(warnings, "\n")
	for _, want := range []string{"listen", "pow"} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings %q do not mention %s", got, want)
		}
	}
}

func TestLoadPeers_WarnsAboutPeerOutsideNAT(t *testing.T) {
	running := parsedConfig(t, peerEntry(t, "10.42.0.2"))
	masqueraded := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
	next := *running
	next.Peers = append(slices.Clone(running.Peers), peerEntry(t, "10.42.0.5"))
	_, warnings, err := loadPeers(writeConfig(t, &next), running, masqueraded)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("peer inside the tunnel subnet: warnings=%v err=%v", warnings, err)
	}

	next.Peers = append(next.Peers, peerEntry(t, "10.43.0.0/24"))
	_, warnings, err = loadPeers(writeConfig(t, &next), running, masqueraded)
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "10.43.0.0/24") {
		t.Fatalf("peer outside nat: warnings=%v err=%v", warnings, err)
	}
}
