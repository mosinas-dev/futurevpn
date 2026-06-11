package wire

import "encoding/binary"

// Data packet header sizes.
const (
	ChannelTagSize = 12
	CounterSize    = 4
	DataHeaderSize = ChannelTagSize + CounterSize // 16
)

// ChannelTag is the 96-bit per-epoch channel identifier. It both
// demultiplexes the session and acts as an unpredictable filter against
// stray or injected packets.
type ChannelTag [ChannelTagSize]byte

// DataHeader is the cleartext prefix of a data packet. The remainder of the
// packet is opaque AEAD ciphertext (with its trailing tag); the wire layer
// does not interpret it. The encoded header doubles as the AEAD additional
// data, so it must be byte-stable.
type DataHeader struct {
	Tag     ChannelTag
	Counter uint32
}

// Append encodes the header (channel_tag || counter, big-endian) onto dst.
func (h DataHeader) Append(dst []byte) []byte {
	dst = append(dst, h.Tag[:]...)
	dst = binary.BigEndian.AppendUint32(dst, h.Counter)
	return dst
}

// ParseDataHeader splits a data packet into its header and the opaque body
// that follows. The body aliases buf; copy it if it must outlive buf.
func ParseDataHeader(buf []byte) (DataHeader, []byte, error) {
	if len(buf) < DataHeaderSize {
		return DataHeader{}, nil, ErrTruncated
	}
	var h DataHeader
	copy(h.Tag[:], buf[:ChannelTagSize])
	h.Counter = binary.BigEndian.Uint32(buf[ChannelTagSize:DataHeaderSize])
	return h, buf[DataHeaderSize:], nil
}
