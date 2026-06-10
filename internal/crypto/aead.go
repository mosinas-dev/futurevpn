package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// AEAD parameters for ГРАНЬ/1: AES-256-GCM. The suite is fixed — there is
// no negotiation and no 128-bit variant — so the key must be exactly 32
// bytes.
const (
	AEADKeySize   = 32
	AEADNonceSize = 12
	AEADTagSize   = 16
)

// ErrKeySize is returned when a key is not exactly AEADKeySize bytes.
var ErrKeySize = errors.New("crypto: AEAD key must be 32 bytes (AES-256-GCM)")

// AEAD wraps an AES-256-GCM instance.
//
// Plain GCM is catastrophic under nonce reuse for a fixed key, but ГРАНЬ/1
// never reuses a (key, nonce) pair: it derives a fresh per-packet key
// K_n = SHAKE256(chain_key || "ГРАНЬ-data" || n) and uses a fixed all-zero
// nonce. Because the key changes every packet, the uniqueness GCM requires
// holds by construction, and no nonce needs to travel on the wire.
type AEAD struct {
	inner cipher.AEAD
}

// NewAEAD constructs an AES-256-GCM AEAD from a 32-byte key.
func NewAEAD(key []byte) (*AEAD, error) {
	if len(key) != AEADKeySize {
		return nil, ErrKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	inner, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AEAD{inner: inner}, nil
}

// NonceSize reports the required nonce length (12).
func (a *AEAD) NonceSize() int { return a.inner.NonceSize() }

// Overhead reports the ciphertext expansion in bytes (16, the tag).
func (a *AEAD) Overhead() int { return a.inner.Overhead() }

// Seal encrypts and authenticates plaintext, appending the result to dst.
// nonce must be NonceSize bytes.
func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return a.inner.Seal(dst, nonce, plaintext, additionalData)
}

// Open authenticates and decrypts ciphertext, appending the plaintext to
// dst. It returns an error if authentication fails.
func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return a.inner.Open(dst, nonce, ciphertext, additionalData)
}
