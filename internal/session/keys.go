package session

import (
	"encoding/binary"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

const (
	channelTagSize = wire.ChannelTagSize // 12
	packetKeySize  = crypto.AEADKeySize  // 32
	chainKeySize   = 32
)

func be32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

// deriveChannelTag computes the per-epoch channel tag for a direction's
// chain key. It both demultiplexes the session and acts as an unpredictable
// filter; including the epoch rotates it on every advance.
func deriveChannelTag(chainKey []byte, epoch uint32) wire.ChannelTag {
	out := crypto.Derive("ГРАНЬ-tag", [][]byte{chainKey, be32(epoch)}, channelTagSize)
	var t wire.ChannelTag
	copy(t[:], out)
	return t
}

// derivePacketKey computes the AEAD key for a single packet. A distinct key
// per counter is what makes the fixed zero nonce safe.
func derivePacketKey(chainKey []byte, counter uint32) [packetKeySize]byte {
	out := crypto.Derive("ГРАНЬ-data", [][]byte{chainKey, be32(counter)}, packetKeySize)
	var k [packetKeySize]byte
	copy(k[:], out)
	return k
}

// deriveNextChainKey advances a direction's chain key into the next epoch,
// folding in the fresh per-epoch X25519 secret ds so the new key — and thus
// all keys it produces — is independent of any long-term key.
func deriveNextChainKey(chainKey, ds []byte, nextEpoch uint32) [chainKeySize]byte {
	out := crypto.Derive("ГРАНЬ-epoch", [][]byte{chainKey, ds, be32(nextEpoch)}, chainKeySize)
	var ck [chainKeySize]byte
	copy(ck[:], out)
	return ck
}
