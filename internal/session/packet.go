package session

import (
	"errors"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// ErrChannelTag means a packet's channel tag does not match the expected
// tag for this direction and epoch — wrong session, wrong epoch, or junk.
var ErrChannelTag = errors.New("session: channel tag mismatch")

// sealPacket builds a full data packet: a cleartext header (channel tag ||
// counter) followed by the AEAD-sealed plaintext. The header is the AEAD
// additional data, the per-packet key comes from the counter, and the nonce
// is a fixed zero.
func sealPacket(chainKey []byte, epoch, counter uint32, plaintext []byte) ([]byte, error) {
	key := derivePacketKey(chainKey, counter)
	aead, err := crypto.NewAEAD(key[:])
	if err != nil {
		return nil, err
	}
	hdr := wire.DataHeader{Tag: deriveChannelTag(chainKey, epoch), Counter: counter}
	out := hdr.Append(make([]byte, 0, wire.DataHeaderSize+len(plaintext)+crypto.AEADTagSize))
	aad := out[:wire.DataHeaderSize] // header doubles as AAD
	var nonce [crypto.AEADNonceSize]byte
	return aead.Seal(out, nonce[:], plaintext, aad), nil
}

// openPacket parses, checks the channel tag, and decrypts a data packet,
// returning the counter and plaintext. It does not consult the replay
// window; that is the caller's responsibility.
func openPacket(chainKey []byte, epoch uint32, packet []byte) (uint32, []byte, error) {
	hdr, body, err := wire.ParseDataHeader(packet)
	if err != nil {
		return 0, nil, err
	}
	if hdr.Tag != deriveChannelTag(chainKey, epoch) {
		return 0, nil, ErrChannelTag
	}
	key := derivePacketKey(chainKey, hdr.Counter)
	aead, err := crypto.NewAEAD(key[:])
	if err != nil {
		return 0, nil, err
	}
	aad := packet[:wire.DataHeaderSize]
	var nonce [crypto.AEADNonceSize]byte
	pt, err := aead.Open(nil, nonce[:], body, aad)
	if err != nil {
		return 0, nil, err
	}
	return hdr.Counter, pt, nil
}
