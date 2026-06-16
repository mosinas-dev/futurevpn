package config_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"gopkg.in/yaml.v3"
)

func TestGenerateIdentity_Valid(t *testing.T) {
	id, err := config.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	kp, err := id.Keypair()
	if err != nil {
		t.Fatalf("Keypair from generated identity: %v", err)
	}
	pub, err := id.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kp.PublicKey(), pub) {
		t.Fatal("identity private/public are inconsistent")
	}
}

func TestIdentity_KeypairFromKnownSeed(t *testing.T) {
	seed := make([]byte, crypto.SignSeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	want, _ := crypto.SignKeypairFromSeed(seed)

	id := config.Identity{Private: base64.StdEncoding.EncodeToString(seed)}
	got, err := id.Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.PublicKey(), want.PublicKey()) {
		t.Fatal("keypair mismatch from known seed")
	}
}

func TestIdentity_RejectsBadBase64(t *testing.T) {
	id := config.Identity{Private: "not!base64!"}
	if _, err := id.Keypair(); err == nil {
		t.Fatal("accepted invalid base64 private key")
	}
}

func TestIdentity_RejectsWrongSeedLength(t *testing.T) {
	id := config.Identity{Private: base64.StdEncoding.EncodeToString([]byte("too short"))}
	if _, err := id.Keypair(); err == nil {
		t.Fatal("accepted wrong-length seed")
	}
}

// When both fields are present they must be consistent; a public key that
// does not match the private seed is a configuration error.
func TestIdentity_RejectsMismatchedPublic(t *testing.T) {
	id, _ := config.GenerateIdentity()
	other, _ := config.GenerateIdentity()
	id.Public = other.Public // now inconsistent
	if _, err := id.Keypair(); err == nil {
		t.Fatal("accepted mismatched private/public pair")
	}
}

func TestIdentity_YAMLRoundTrip(t *testing.T) {
	id, _ := config.GenerateIdentity()
	out, err := yaml.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	var got config.Identity
	if err := yaml.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Fatalf("round-trip mismatch:\n%+v\n%+v", got, id)
	}
}

func TestParsePublicKey(t *testing.T) {
	id, _ := config.GenerateIdentity()
	pub, err := config.ParsePublicKey(id.Public)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != crypto.SignPublicKeySize {
		t.Fatalf("pubkey len = %d", len(pub))
	}
}

func TestParsePublicKey_Rejects(t *testing.T) {
	if _, err := config.ParsePublicKey("@@@"); err == nil {
		t.Fatal("accepted bad base64 public key")
	}
	if _, err := config.ParsePublicKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("accepted wrong-length public key")
	}
}
