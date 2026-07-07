package config

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/tun"
	"gopkg.in/yaml.v3"
)

// DefaultMTU is the tunnel MTU applied when a config omits it.
const DefaultMTU = 1380

const (
	minMTU = 576
	maxMTU = 1500
)

// Tunnel describes the local TUN interface.
type Tunnel struct {
	Name    string   `yaml:"name"`    // interface name; empty lets the OS pick
	Address string   `yaml:"address"` // CIDR, e.g. "10.42.0.2/24"
	MTU     int      `yaml:"mtu"`
	Routes  []string `yaml:"routes"` // CIDRs routed into the tunnel
	DNS     []string `yaml:"dns"`    // resolvers while the tunnel is up, client only
}

// Prefix returns the tunnel address as a parsed prefix.
func (t Tunnel) Prefix() (netip.Prefix, error) { return netip.ParsePrefix(t.Address) }

// Link renders the tunnel as the addressing to apply to device name. Both
// binaries need the same description, so it is built in one place.
func (t Tunnel) Link(name string) (tun.Link, error) {
	addr, err := t.Prefix()
	if err != nil {
		return tun.Link{}, fmt.Errorf("config: tunnel.address: %w", err)
	}
	routes, err := t.RoutePrefixes()
	if err != nil {
		return tun.Link{}, err
	}
	dns, err := t.DNSAddrs()
	if err != nil {
		return tun.Link{}, err
	}
	return tun.Link{Name: name, Address: addr, MTU: t.MTU, Routes: routes, DNS: dns}, nil
}

func (t Tunnel) DNSAddrs() ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(t.DNS))
	for i, s := range t.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("config: tunnel.dns[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// RoutePrefixes returns the routes to steer into the tunnel.
func (t Tunnel) RoutePrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(t.Routes))
	for i, r := range t.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, fmt.Errorf("config: tunnel.routes[%d]: %w", i, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// ServerRef is the client's view of its server.
type ServerRef struct {
	Address string `yaml:"address"` // host:port
	Public  string `yaml:"public"`  // base64 Ed25519 public key
}

// ClientConfig is the gran-client configuration.
type ClientConfig struct {
	Server   ServerRef `yaml:"server"`
	Identity Identity  `yaml:"identity"`
	Tunnel   Tunnel    `yaml:"tunnel"`
}

// Peer is one authorized client in a server config. Address is the inner
// range its key is allowed to use: the server routes those addresses to it
// and refuses any other source from it.
type Peer struct {
	Public  string `yaml:"public"`
	Address string `yaml:"address"` // CIDR or a bare address (a host route)
}

// PeerRoute binds one peer identity to the inner prefix it owns.
type PeerRoute struct {
	Public ed25519.PublicKey
	Prefix netip.Prefix
}

// parsePeerPrefix accepts either a CIDR or a bare address, which stands for
// that host alone.
func parsePeerPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a prefix", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// PeerRoutes returns every peer with the inner prefix it owns, ready to
// load into the server routing table.
func (c *ServerConfig) PeerRoutes() ([]PeerRoute, error) {
	out := make([]PeerRoute, 0, len(c.Peers))
	for i, p := range c.Peers {
		pub, err := ParsePublicKey(p.Public)
		if err != nil {
			return nil, fmt.Errorf("config: peers[%d].public: %w", i, err)
		}
		prefix, err := parsePeerPrefix(p.Address)
		if err != nil {
			return nil, fmt.Errorf("config: peers[%d].address: %w", i, err)
		}
		out = append(out, PeerRoute{Public: pub, Prefix: prefix})
	}
	return out, nil
}

// Admission control: below this many handshakes in flight the server
// answers INIT directly; above it, every INIT must carry proof of work.
type PoW struct {
	Difficulty   int `yaml:"difficulty"` // leading zero bits
	PendingLimit int `yaml:"pending_limit"`
}

const (
	DefaultPoWDifficulty = 18
	DefaultPendingLimit  = 64

	// About 4 s on a laptop at 22 bits, and the challenge expires after 30 to 60 s.
	minPoWDifficulty = 8
	maxPoWDifficulty = 22
)

func (p PoW) validate() error {
	if p.Difficulty < minPoWDifficulty || p.Difficulty > maxPoWDifficulty {
		return fmt.Errorf("config: pow.difficulty %d out of range [%d, %d]", p.Difficulty, minPoWDifficulty, maxPoWDifficulty)
	}
	if p.PendingLimit < 1 {
		return fmt.Errorf("config: pow.pending_limit must be positive")
	}
	return nil
}

type Metrics struct {
	Listen string `yaml:"listen"` // host:port for /metrics; empty turns it off
}

type NAT struct {
	Enable bool   `yaml:"enable"`
	Egress string `yaml:"egress"` // outbound interface; empty takes the default route's
}

// ServerConfig is the gran-server configuration.
type ServerConfig struct {
	Listen   string   `yaml:"listen"` // host:port
	Identity Identity `yaml:"identity"`
	Tunnel   Tunnel   `yaml:"tunnel"`
	Peers    []Peer   `yaml:"peers"`
	NAT      NAT      `yaml:"nat"`
	PoW      PoW      `yaml:"pow"`
	Metrics  Metrics  `yaml:"metrics"`
}

// ParseClientConfig decodes, defaults, and validates a client config.
func ParseClientConfig(data []byte) (*ClientConfig, error) {
	var c ClientConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: parse client: %w", err)
	}
	if c.Tunnel.MTU == 0 {
		c.Tunnel.MTU = DefaultMTU
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseServerConfig decodes, defaults, and validates a server config.
func ParseServerConfig(data []byte) (*ServerConfig, error) {
	var c ServerConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: parse server: %w", err)
	}
	if c.Tunnel.MTU == 0 {
		c.Tunnel.MTU = DefaultMTU
	}
	if c.PoW.Difficulty == 0 {
		c.PoW.Difficulty = DefaultPoWDifficulty
	}
	if c.PoW.PendingLimit == 0 {
		c.PoW.PendingLimit = DefaultPendingLimit
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadClientConfig reads and parses a client config file.
func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseClientConfig(data)
}

// LoadServerConfig reads and parses a server config file.
func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseServerConfig(data)
}

func (c *ClientConfig) validate() error {
	if err := validateHostPort(c.Server.Address); err != nil {
		return fmt.Errorf("config: server.address: %w", err)
	}
	if _, err := ParsePublicKey(c.Server.Public); err != nil {
		return fmt.Errorf("config: server.public: %w", err)
	}
	if _, err := c.Identity.Keypair(); err != nil {
		return err
	}
	return c.Tunnel.validate()
}

func (c *ServerConfig) validate() error {
	if err := validateHostPort(c.Listen); err != nil {
		return fmt.Errorf("config: listen: %w", err)
	}
	if _, err := c.Identity.Keypair(); err != nil {
		return err
	}
	if err := c.Tunnel.validate(); err != nil {
		return err
	}
	if len(c.Tunnel.DNS) > 0 {
		return fmt.Errorf("config: tunnel.dns is a client setting")
	}
	for i, r := range c.Tunnel.Routes {
		if p, _ := netip.ParsePrefix(r); p.Bits() == 0 {
			return fmt.Errorf("config: tunnel.routes[%d]: a default route is a client setting", i)
		}
	}
	if err := c.PoW.validate(); err != nil {
		return err
	}
	if c.Metrics.Listen != "" {
		if err := validateHostPort(c.Metrics.Listen); err != nil {
			return fmt.Errorf("config: metrics.listen: %w", err)
		}
	}
	if len(c.Peers) == 0 {
		return fmt.Errorf("config: at least one peer is required")
	}
	for i, p := range c.Peers {
		if _, err := ParsePublicKey(p.Public); err != nil {
			return fmt.Errorf("config: peers[%d].public: %w", i, err)
		}
		if p.Address == "" {
			return fmt.Errorf("config: peers[%d].address is required", i)
		}
		if _, err := parsePeerPrefix(p.Address); err != nil {
			return fmt.Errorf("config: peers[%d].address: %w", i, err)
		}
	}
	return nil
}

func (t Tunnel) validate() error {
	if _, err := netip.ParsePrefix(t.Address); err != nil {
		return fmt.Errorf("config: tunnel.address: %w", err)
	}
	if t.MTU < minMTU || t.MTU > maxMTU {
		return fmt.Errorf("config: tunnel.mtu %d out of range [%d, %d]", t.MTU, minMTU, maxMTU)
	}
	for i, r := range t.Routes {
		if _, err := netip.ParsePrefix(r); err != nil {
			return fmt.Errorf("config: tunnel.routes[%d]: %w", i, err)
		}
	}
	_, err := t.DNSAddrs()
	return err
}

// Keypair returns the client's signing identity.
func (c *ClientConfig) Keypair() (crypto.SignKeypair, error) { return c.Identity.Keypair() }

// ServerPublicKey returns the configured server identity.
func (c *ClientConfig) ServerPublicKey() (ed25519.PublicKey, error) {
	return ParsePublicKey(c.Server.Public)
}

// Keypair returns the server's signing identity.
func (c *ServerConfig) Keypair() (crypto.SignKeypair, error) { return c.Identity.Keypair() }

// Authorizer returns a predicate that accepts exactly the configured peers.
func (c *ServerConfig) Authorizer() (func(ed25519.PublicKey) bool, error) {
	allowed := make(map[string]bool, len(c.Peers))
	for i, p := range c.Peers {
		pub, err := ParsePublicKey(p.Public)
		if err != nil {
			return nil, fmt.Errorf("config: peers[%d].public: %w", i, err)
		}
		allowed[string(pub)] = true
	}
	return func(pub ed25519.PublicKey) bool { return allowed[string(pub)] }, nil
}

// validateHostPort checks that s is a "host:port" with a numeric port in
// range. It does not resolve the host.
func validateHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("empty host")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}
