package handshake

import "github.com/mosinas-dev/futurevpn/internal/crypto"

// keySize is the length of every key in the schedule.
const keySize = 32

// deriveRoot mixes the post-quantum and classical shared secrets together
// with the post-INIT transcript into the root key. Binding the transcript
// here ties the root to the exact ephemeral keys both peers exchanged.
func deriveRoot(ssMLKEM, ssDH, tInit []byte) []byte {
	return crypto.Derive("ГРАНЬ-rk", [][]byte{ssMLKEM, ssDH, tInit}, keySize)
}

// deriveHandshakeKeys derives the two directional keys that encrypt the
// enc_sig_id authentication blobs (server's and client's). Distinct labels
// keep the directions independent.
func deriveHandshakeKeys(rk []byte) (server, client []byte) {
	server = crypto.Derive("ГРАНЬ-hs-s", [][]byte{rk}, keySize)
	client = crypto.Derive("ГРАНЬ-hs-c", [][]byte{rk}, keySize)
	return server, client
}

// deriveTrafficKeys derives the per-direction chain keys handed to the
// session layer, bound to the final (post-CONFIRM) transcript.
func deriveTrafficKeys(rk, tConfirm []byte) (c2s, s2c []byte) {
	c2s = crypto.Derive("ГРАНЬ-c2s", [][]byte{rk, tConfirm}, keySize)
	s2c = crypto.Derive("ГРАНЬ-s2c", [][]byte{rk, tConfirm}, keySize)
	return c2s, s2c
}
