package crypto

import (
	"crypto/sha3"
	"encoding/binary"
)

// labelSep separates the domain-separation label from the input section in
// the SHAKE256 absorb stream. Labels are fixed ASCII constants and never
// contain this byte, so the boundary is unambiguous.
const labelSep = 0x00

// Derive is the single key-derivation primitive of ГРАНЬ/1. It absorbs a
// domain-separation label followed by a length-prefixed sequence of inputs
// into SHAKE256 and squeezes outLen bytes.
//
// The absorb stream is:
//
//	label || 0x00 || ( len(input[i]) as uint64 BE || input[i] )*
//
// Length-prefixing makes the input list injective: distinct input vectors
// can never absorb to the same byte stream (e.g. {"ab","c"} vs {"a","bc"}),
// which a naive concatenation would conflate.
func Derive(label string, inputs [][]byte, outLen int) []byte {
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte(label))
	_, _ = h.Write([]byte{labelSep})

	var lenbuf [8]byte
	for _, in := range inputs {
		binary.BigEndian.PutUint64(lenbuf[:], uint64(len(in)))
		_, _ = h.Write(lenbuf[:])
		_, _ = h.Write(in)
	}

	out := make([]byte, outLen)
	_, _ = h.Read(out)
	return out
}
