package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
)

// twoIdentities generates a client and a server identity for building test
// configs.
func twoIdentities(t *testing.T) (clientID, serverID config.Identity) {
	t.Helper()
	c, err := config.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s, err := config.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func validClientYAML(t *testing.T) []byte {
	c, s := twoIdentities(t)
	return []byte("" +
		"server:\n" +
		"  address: \"203.0.113.10:51820\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"identity:\n" +
		"  private: \"" + c.Private + "\"\n" +
		"  public: \"" + c.Public + "\"\n" +
		"tunnel:\n" +
		"  address: \"10.42.0.2/24\"\n" +
		"  mtu: 1380\n" +
		"  routes:\n" +
		"    - \"10.42.0.0/24\"\n")
}

// validServerYAML returns a valid server config and the client identity it
// authorizes.
func validServerYAML(t *testing.T) ([]byte, config.Identity) {
	c, s := twoIdentities(t)
	y := []byte("" +
		"listen: \"0.0.0.0:51820\"\n" +
		"identity:\n" +
		"  private: \"" + s.Private + "\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"tunnel:\n" +
		"  address: \"10.42.0.1/24\"\n" +
		"peers:\n" +
		"  - public: \"" + c.Public + "\"\n" +
		"    address: \"10.42.0.2/32\"\n")
	return y, c
}

func TestParseClientConfig_Valid(t *testing.T) {
	c, err := config.ParseClientConfig(validClientYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Keypair(); err != nil {
		t.Errorf("keypair: %v", err)
	}
	if _, err := c.ServerPublicKey(); err != nil {
		t.Errorf("server public key: %v", err)
	}
	if c.Tunnel.MTU != 1380 {
		t.Errorf("mtu = %d", c.Tunnel.MTU)
	}
}

func TestParseClientConfig_DefaultMTU(t *testing.T) {
	c, _ := twoIdentities(t)
	_, s := twoIdentities(t)
	y := []byte("server:\n  address: \"h:1\"\n  public: \"" + s.Public + "\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"10.0.0.2/24\"\n")
	cfg, err := config.ParseClientConfig(y)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tunnel.MTU != config.DefaultMTU {
		t.Fatalf("default mtu not applied: %d", cfg.Tunnel.MTU)
	}
}

func TestParseClientConfig_Rejects(t *testing.T) {
	_, s := twoIdentities(t)
	c, _ := twoIdentities(t)
	cases := map[string][]byte{
		"missing server address": []byte("server:\n  public: \"" + s.Public + "\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"10.0.0.2/24\"\n"),
		"bad server public":      []byte("server:\n  address: \"h:1\"\n  public: \"@@@\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"10.0.0.2/24\"\n"),
		"bad tunnel cidr":        []byte("server:\n  address: \"h:1\"\n  public: \"" + s.Public + "\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"not-a-cidr\"\n"),
		"bad route cidr":         []byte("server:\n  address: \"h:1\"\n  public: \"" + s.Public + "\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"10.0.0.2/24\"\n  routes:\n    - \"bad\"\n"),
		"mtu too small":          []byte("server:\n  address: \"h:1\"\n  public: \"" + s.Public + "\"\nidentity:\n  private: \"" + c.Private + "\"\ntunnel:\n  address: \"10.0.0.2/24\"\n  mtu: 10\n"),
	}
	for name, y := range cases {
		if _, err := config.ParseClientConfig(y); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestParseServerConfig_Valid(t *testing.T) {
	y, clientID := validServerYAML(t)
	c, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Keypair(); err != nil {
		t.Errorf("keypair: %v", err)
	}
	auth, err := c.Authorizer()
	if err != nil {
		t.Fatal(err)
	}
	// The listed peer is authorized; a random key is not.
	allowed, _ := clientID.PublicKey()
	if !auth(allowed) {
		t.Error("listed peer rejected")
	}
	other, _ := config.GenerateIdentity()
	otherPub, _ := other.PublicKey()
	if auth(otherPub) {
		t.Error("unlisted peer authorized")
	}
}

func TestParseServerConfig_Rejects(t *testing.T) {
	_, s := twoIdentities(t)
	cases := map[string][]byte{
		"no peers":     []byte("listen: \"0.0.0.0:1\"\nidentity:\n  private: \"" + s.Private + "\"\ntunnel:\n  address: \"10.0.0.1/24\"\n"),
		"bad listen":   []byte("listen: \"nope\"\nidentity:\n  private: \"" + s.Private + "\"\ntunnel:\n  address: \"10.0.0.1/24\"\npeers:\n  - public: \"" + s.Public + "\"\n"),
		"bad peer":     []byte("listen: \"0.0.0.0:1\"\nidentity:\n  private: \"" + s.Private + "\"\ntunnel:\n  address: \"10.0.0.1/24\"\npeers:\n  - public: \"@@@\"\n"),
		"bad tun cidr": []byte("listen: \"0.0.0.0:1\"\nidentity:\n  private: \"" + s.Private + "\"\ntunnel:\n  address: \"x\"\npeers:\n  - public: \"" + s.Public + "\"\n"),
	}
	for name, y := range cases {
		if _, err := config.ParseServerConfig(y); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadClientConfig_File(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(path, validClientYAML(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadClientConfig(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := config.LoadClientConfig(filepath.Join(dir, "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

// The server binds each peer to the inner addresses its key may use, so the
// peer entry carries a prefix and the config hands it over ready to route.
func TestServerConfig_PeerRoutes(t *testing.T) {
	c, s := twoIdentities(t)
	y := []byte("" +
		"listen: \"0.0.0.0:51820\"\n" +
		"identity:\n" +
		"  private: \"" + s.Private + "\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"tunnel:\n" +
		"  name: \"gran0\"\n" +
		"  address: \"10.42.0.1/24\"\n" +
		"peers:\n" +
		"  - public: \"" + c.Public + "\"\n" +
		"    address: \"10.42.0.2/32\"\n")

	cfg, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Tunnel.Name != "gran0" {
		t.Fatalf("tunnel name %q", cfg.Tunnel.Name)
	}
	routes, err := cfg.PeerRoutes()
	if err != nil {
		t.Fatalf("PeerRoutes: %v", err)
	}
	if len(routes) != 1 {
		t.Fatalf("%d routes, want 1", len(routes))
	}
	pub, err := config.ParsePublicKey(c.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !routes[0].Public.Equal(pub) {
		t.Fatal("route bound to the wrong peer")
	}
	if routes[0].Prefix.String() != "10.42.0.2/32" {
		t.Fatalf("prefix %v", routes[0].Prefix)
	}
}

// A bare address is the common case for a single client, and means that one
// host only.
func TestServerConfig_PeerAddressWithoutMaskIsAHostRoute(t *testing.T) {
	c, s := twoIdentities(t)
	y := []byte("" +
		"listen: \"0.0.0.0:51820\"\n" +
		"identity:\n" +
		"  private: \"" + s.Private + "\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"tunnel:\n" +
		"  address: \"10.42.0.1/24\"\n" +
		"peers:\n" +
		"  - public: \"" + c.Public + "\"\n" +
		"    address: \"10.42.0.2\"\n")

	cfg, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	routes, err := cfg.PeerRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].Prefix.String() != "10.42.0.2/32" {
		t.Fatalf("prefix %v, want a host route", routes[0].Prefix)
	}
}

func TestParseServerConfig_RejectsPeerWithoutAddress(t *testing.T) {
	c, s := twoIdentities(t)
	y := []byte("" +
		"listen: \"0.0.0.0:51820\"\n" +
		"identity:\n" +
		"  private: \"" + s.Private + "\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"tunnel:\n" +
		"  address: \"10.42.0.1/24\"\n" +
		"peers:\n" +
		"  - public: \"" + c.Public + "\"\n")
	if _, err := config.ParseServerConfig(y); err == nil {
		t.Fatal("peer without an inner address accepted")
	}
}

func TestParseServerConfig_RejectsBadPeerAddress(t *testing.T) {
	c, s := twoIdentities(t)
	y := []byte("" +
		"listen: \"0.0.0.0:51820\"\n" +
		"identity:\n" +
		"  private: \"" + s.Private + "\"\n" +
		"  public: \"" + s.Public + "\"\n" +
		"tunnel:\n" +
		"  address: \"10.42.0.1/24\"\n" +
		"peers:\n" +
		"  - public: \"" + c.Public + "\"\n" +
		"    address: \"not-an-address\"\n")
	if _, err := config.ParseServerConfig(y); err == nil {
		t.Fatal("malformed peer address accepted")
	}
}

// Both binaries hand the same description to the platform, so the config
// renders it once: parsed address, MTU and routes under a device name.
func TestTunnel_Link(t *testing.T) {
	cfg, err := config.ParseClientConfig(validClientYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	link, err := cfg.Tunnel.Link("utun4")
	if err != nil {
		t.Fatalf("Link: %v", err)
	}
	if link.Name != "utun4" {
		t.Fatalf("name %q", link.Name)
	}
	if link.Address.String() != "10.42.0.2/24" {
		t.Fatalf("address %v", link.Address)
	}
	if link.MTU != 1380 {
		t.Fatalf("mtu %d", link.MTU)
	}
	if len(link.Routes) != 1 || link.Routes[0].String() != "10.42.0.0/24" {
		t.Fatalf("routes %v", link.Routes)
	}
}

func TestTunnel_LinkRejectsBadAddress(t *testing.T) {
	tn := config.Tunnel{Address: "10.42.0.2", MTU: 1380}
	if _, err := tn.Link("utun4"); err == nil {
		t.Fatal("address without a prefix length accepted")
	}
}
