package handshake

import (
	"crypto/ed25519"
	"errors"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

// Handshake authentication and processing errors. Exported so the control
// and transport layers can distinguish, e.g., an unauthorized peer from a
// malformed message.
var (
	ErrAuthFormat     = errors.New("handshake: malformed auth blob")
	ErrBadSignature   = errors.New("handshake: signature verification failed")
	ErrServerIdentity = errors.New("handshake: server identity mismatch")
	ErrUnauthorized   = errors.New("handshake: client not authorized")
	ErrStaleInit      = errors.New("handshake: INIT timestamp outside freshness window")
	// ErrRetryBeforeInit is returned by Client.Retry when Init was never called.
	ErrRetryBeforeInit = errors.New("handshake: retry before init")
)

// authPlainSize is the plaintext inside enc_sig_id: signature || pubkey.
const authPlainSize = crypto.SignatureSize + crypto.SignPublicKeySize

// Result is the outcome of a completed handshake, handed to the session
// layer. The two chain keys seed the per-direction packet key schedules;
// PeerStatic is the authenticated long-term identity of the remote peer.
type Result struct {
	ChainC2S   [32]byte
	ChainS2C   [32]byte
	PeerStatic ed25519.PublicKey
}

// sealAuth builds an enc_sig_id blob: it signs the transcript with id, then
// AEAD-seals (signature || id-pubkey) under key with a zero nonce and the
// transcript as additional data.
func sealAuth(key []byte, id crypto.SignKeypair, transcript []byte) ([]byte, error) {
	aead, err := crypto.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, 0, authPlainSize)
	plain = append(plain, id.Sign(transcript)...)
	plain = append(plain, id.PublicKey()...)
	var nonce [crypto.AEADNonceSize]byte
	return aead.Seal(nil, nonce[:], plain, transcript), nil
}

// openAuth reverses sealAuth: it decrypts the blob, checks the framing, and
// verifies the contained signature over the transcript. On success it
// returns the signer's public key (still to be checked against policy).
func openAuth(key, encSigID, transcript []byte) (ed25519.PublicKey, error) {
	aead, err := crypto.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	var nonce [crypto.AEADNonceSize]byte
	plain, err := aead.Open(nil, nonce[:], encSigID, transcript)
	if err != nil {
		return nil, err
	}
	if len(plain) != authPlainSize {
		return nil, ErrAuthFormat
	}
	sig := plain[:crypto.SignatureSize]
	pub := ed25519.PublicKey(plain[crypto.SignatureSize:])
	if !crypto.Verify(pub, transcript, sig) {
		return nil, ErrBadSignature
	}
	return pub, nil
}
