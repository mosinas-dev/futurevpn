package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

// Identity is a peer's long-term Ed25519 identity as stored in a config
// file: base64 of the 32-byte seed (private) and of the 32-byte public key.
// The public key is redundant but convenient — operators copy it into the
// other side's peer list.
type Identity struct {
	Private string `yaml:"private"`
	Public  string `yaml:"public"`
}

// GenerateIdentity creates a fresh identity with both fields populated.
func GenerateIdentity() (Identity, error) {
	kp, err := crypto.GenerateSignKeypair()
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		Private: base64.StdEncoding.EncodeToString(kp.Seed()),
		Public:  base64.StdEncoding.EncodeToString(kp.PublicKey()),
	}, nil
}

// Keypair decodes the private seed into a signing keypair. If Public is set,
// it must match the key derived from the seed.
func (id Identity) Keypair() (crypto.SignKeypair, error) {
	seed, err := base64.StdEncoding.DecodeString(id.Private)
	if err != nil {
		return crypto.SignKeypair{}, fmt.Errorf("config: decode private key: %w", err)
	}
	kp, err := crypto.SignKeypairFromSeed(seed)
	if err != nil {
		return crypto.SignKeypair{}, fmt.Errorf("config: private key: %w", err)
	}
	if id.Public != "" {
		pub, err := ParsePublicKey(id.Public)
		if err != nil {
			return crypto.SignKeypair{}, err
		}
		if !bytes.Equal(pub, kp.PublicKey()) {
			return crypto.SignKeypair{}, errors.New("config: identity public key does not match private key")
		}
	}
	return kp, nil
}

// PublicKey decodes the public field.
func (id Identity) PublicKey() (ed25519.PublicKey, error) {
	return ParsePublicKey(id.Public)
}

// ParsePublicKey decodes a base64-encoded 32-byte Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("config: decode public key: %w", err)
	}
	if len(raw) != crypto.SignPublicKeySize {
		return nil, fmt.Errorf("config: public key must be %d bytes, got %d", crypto.SignPublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
