package wire

import (
	"errors"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
)

// Handshake field sizes. Identity-derived sizes reference the crypto suite
// so the wire layout stays in lockstep with the primitives.
const (
	NonceSize          = 16 // client nonce in INIT
	PowSolSize         = 16 // proof-of-work solution in INIT
	TimestampSize      = 12 // TAI64N
	ChallengeNonceSize = 32 // server nonce in CHALLENGE

	// EncSigID is an AEAD ciphertext over sig || identity pubkey: an
	// Ed25519 signature, the signer's public key, and the AEAD tag.
	EncSigIDSize = crypto.SignatureSize + crypto.SignPublicKeySize + crypto.AEADTagSize
)

// Encoded message sizes (including the 4-byte header).
const (
	InitSize      = HeaderSize + NonceSize + PowSolSize + crypto.X25519KeySize + crypto.MLKEMEncapKeySize + TimestampSize
	ChallengeSize = HeaderSize + ChallengeNonceSize + 1
	RespondSize   = HeaderSize + crypto.X25519KeySize + crypto.MLKEMCiphertextSize + EncSigIDSize
	ConfirmSize   = HeaderSize + EncSigIDSize
)

// Decode errors specific to handshake framing.
var (
	ErrWrongType    = errors.New("wire: wrong message type for decoder")
	ErrTrailingData = errors.New("wire: trailing bytes after message")
)

// Init is the first handshake message (client → server).
type Init struct {
	NonceC    [NonceSize]byte
	PowSol    [PowSolSize]byte
	EphDH     [crypto.X25519KeySize]byte
	EphMLKEM  [crypto.MLKEMEncapKeySize]byte
	Timestamp [TimestampSize]byte
}

// Challenge is the optional anti-DoS reply (server → client).
type Challenge struct {
	NonceS     [ChallengeNonceSize]byte
	Difficulty uint8
}

// Respond is the server's authenticated reply (server → client).
type Respond struct {
	EphDH    [crypto.X25519KeySize]byte
	CtMLKEM  [crypto.MLKEMCiphertextSize]byte
	EncSigID [EncSigIDSize]byte
}

// Confirm is the client's key-confirmation message (client → server).
type Confirm struct {
	EncSigID [EncSigIDSize]byte
}

// Encode appends the full INIT message (header + body) to dst.
func (m *Init) Encode(dst []byte) []byte {
	dst = AppendHeader(dst, MsgInit)
	dst = append(dst, m.NonceC[:]...)
	dst = append(dst, m.PowSol[:]...)
	dst = append(dst, m.EphDH[:]...)
	dst = append(dst, m.EphMLKEM[:]...)
	dst = append(dst, m.Timestamp[:]...)
	return dst
}

// Encode appends the full CHALLENGE message to dst.
func (m *Challenge) Encode(dst []byte) []byte {
	dst = AppendHeader(dst, MsgChallenge)
	dst = append(dst, m.NonceS[:]...)
	dst = append(dst, m.Difficulty)
	return dst
}

// Encode appends the full RESPOND message to dst.
func (m *Respond) Encode(dst []byte) []byte {
	dst = AppendHeader(dst, MsgRespond)
	dst = append(dst, m.EphDH[:]...)
	dst = append(dst, m.CtMLKEM[:]...)
	dst = append(dst, m.EncSigID[:]...)
	return dst
}

// Encode appends the full CONFIRM message to dst.
func (m *Confirm) Encode(dst []byte) []byte {
	dst = AppendHeader(dst, MsgConfirm)
	dst = append(dst, m.EncSigID[:]...)
	return dst
}

// DecodeInit parses a full INIT message.
func DecodeInit(buf []byte) (*Init, error) {
	r, err := bodyReader(buf, MsgInit)
	if err != nil {
		return nil, err
	}
	m := new(Init)
	if err := readArrays(r, m.NonceC[:], m.PowSol[:], m.EphDH[:], m.EphMLKEM[:], m.Timestamp[:]); err != nil {
		return nil, err
	}
	return m, finish(r)
}

// DecodeChallenge parses a full CHALLENGE message.
func DecodeChallenge(buf []byte) (*Challenge, error) {
	r, err := bodyReader(buf, MsgChallenge)
	if err != nil {
		return nil, err
	}
	m := new(Challenge)
	if err := readArrays(r, m.NonceS[:]); err != nil {
		return nil, err
	}
	d, err := r.byte()
	if err != nil {
		return nil, err
	}
	m.Difficulty = d
	return m, finish(r)
}

// DecodeRespond parses a full RESPOND message.
func DecodeRespond(buf []byte) (*Respond, error) {
	r, err := bodyReader(buf, MsgRespond)
	if err != nil {
		return nil, err
	}
	m := new(Respond)
	if err := readArrays(r, m.EphDH[:], m.CtMLKEM[:], m.EncSigID[:]); err != nil {
		return nil, err
	}
	return m, finish(r)
}

// DecodeConfirm parses a full CONFIRM message.
func DecodeConfirm(buf []byte) (*Confirm, error) {
	r, err := bodyReader(buf, MsgConfirm)
	if err != nil {
		return nil, err
	}
	m := new(Confirm)
	if err := readArrays(r, m.EncSigID[:]); err != nil {
		return nil, err
	}
	return m, finish(r)
}

// bodyReader validates the header and message type, returning a reader over
// the message body.
func bodyReader(buf []byte, want MsgType) (*reader, error) {
	typ, rest, err := ParseHeader(buf)
	if err != nil {
		return nil, err
	}
	if typ != want {
		return nil, ErrWrongType
	}
	return newReader(rest), nil
}

// readArrays fills each destination slice in order from r.
func readArrays(r *reader, dsts ...[]byte) error {
	for _, dst := range dsts {
		s, err := r.bytes(len(dst))
		if err != nil {
			return err
		}
		copy(dst, s)
	}
	return nil
}

// finish asserts the message consumed the buffer exactly. Fixed-size
// handshake messages tolerate no trailing bytes in v1.
func finish(r *reader) error {
	if len(r.remaining()) != 0 {
		return ErrTrailingData
	}
	return nil
}
