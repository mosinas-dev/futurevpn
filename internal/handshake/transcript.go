package handshake

import "github.com/mosinas-dev/futurevpn/internal/crypto"

const transcriptSize = 32

// transcript is a rolling hash chain over every handshake byte. Each mix
// folds the previous digest and the new chunk through the length-prefixed
// SHAKE256 KDF, so the digest binds both the content and the ordering of
// messages; any tampered byte diverges every later derivation.
type transcript struct {
	h [transcriptSize]byte
}

// newTranscript starts from a fixed domain-separated seed, so two peers
// that mix the same byte sequence arrive at the same digest.
func newTranscript() transcript {
	return transcript{h: [transcriptSize]byte(crypto.Derive("ГРАНЬ-transcript-seed", nil, transcriptSize))}
}

// mix folds chunk into the running digest.
func (t *transcript) mix(chunk []byte) {
	t.h = [transcriptSize]byte(crypto.Derive("ГРАНЬ-transcript", [][]byte{t.h[:], chunk}, transcriptSize))
}

// sum returns a copy of the current digest.
func (t transcript) sum() []byte {
	out := make([]byte, transcriptSize)
	copy(out, t.h[:])
	return out
}
