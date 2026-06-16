package config

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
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
	Address string   `yaml:"address"` // CIDR, e.g. "10.42.0.2/24"
	MTU     int      `yaml:"mtu"`
	Routes  []string `yaml:"routes"` // CIDRs routed into the tunnel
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

// Peer is one authorized client in a server config.
type Peer struct {
	Public string `yaml:"public"`
}

// ServerConfig is the gran-server configuration.
type ServerConfig struct {
	Listen   string   `yaml:"listen"` // host:port
	Identity Identity `yaml:"identity"`
	Tunnel   Tunnel   `yaml:"tunnel"`
	Peers    []Peer   `yaml:"peers"`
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
	if len(c.Peers) == 0 {
		return fmt.Errorf("config: at least one peer is required")
	}
	for i, p := range c.Peers {
		if _, err := ParsePublicKey(p.Public); err != nil {
			return fmt.Errorf("config: peers[%d].public: %w", i, err)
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
	return nil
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
