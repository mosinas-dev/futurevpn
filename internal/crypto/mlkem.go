package crypto

import (
	"crypto/mlkem"
	"errors"
)

// ML-KEM-768 sizes (FIPS 203, NIST security category 3). Provides the
// post-quantum half of the ГРАНЬ/1 hybrid key agreement.
const (
	MLKEMSeedSize       = mlkem.SeedSize                // 64
	MLKEMSharedKeySize  = mlkem.SharedKeySize           // 32
	MLKEMCiphertextSize = mlkem.CiphertextSize768       // 1088
	MLKEMEncapKeySize   = mlkem.EncapsulationKeySize768 // 1184
)

// ErrMLKEMSeedSize is returned when an ML-KEM seed is the wrong length.
var ErrMLKEMSeedSize = errors.New("crypto: ML-KEM seed must be 64 bytes")

// MLKEMKeypair holds an ML-KEM-768 decapsulation key (the private half)
// and exposes its encapsulation key (the public half).
type MLKEMKeypair struct {
	dk *mlkem.DecapsulationKey768
}

// GenerateMLKEM creates a fresh keypair from the OS CSPRNG.
func GenerateMLKEM() (MLKEMKeypair, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return MLKEMKeypair{}, err
	}
	return MLKEMKeypair{dk: dk}, nil
}

// MLKEMFromSeed deterministically reconstructs a keypair from a 64-byte
// seed. Used for reproducible test vectors.
func MLKEMFromSeed(seed []byte) (MLKEMKeypair, error) {
	if len(seed) != MLKEMSeedSize {
		return MLKEMKeypair{}, ErrMLKEMSeedSize
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return MLKEMKeypair{}, err
	}
	return MLKEMKeypair{dk: dk}, nil
}

// EncapsulationKey returns the 1184-byte public encapsulation key.
func (k MLKEMKeypair) EncapsulationKey() []byte {
	return k.dk.EncapsulationKey().Bytes()
}

// Seed returns the 64-byte seed that reproduces this keypair.
func (k MLKEMKeypair) Seed() []byte {
	return k.dk.Bytes()
}

// Decapsulate recovers the shared secret from a ciphertext. ML-KEM uses
// implicit rejection: an invalid ciphertext of the correct length yields a
// pseudorandom key rather than an error. A wrong-length ciphertext errors.
func (k MLKEMKeypair) Decapsulate(ciphertext []byte) ([]byte, error) {
	return k.dk.Decapsulate(ciphertext)
}

// MLKEMEncapsulate generates a shared secret and the ciphertext that lets
// the holder of the matching decapsulation key recover it. encapKey is the
// peer's 1184-byte encapsulation key.
func MLKEMEncapsulate(encapKey []byte) (sharedKey, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKey)
	if err != nil {
		return nil, nil, err
	}
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}
