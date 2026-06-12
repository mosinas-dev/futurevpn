package wire

import (
	"encoding/binary"
	"errors"
)

// FrameHeaderSize is the per-frame overhead: type(1) || length(2).
const FrameHeaderSize = 3

// MaxFramePayloadSize is the largest payload a single frame can carry,
// bounded by the 16-bit length field.
const MaxFramePayloadSize = 0xFFFF

// ErrFrameTooLarge is returned when a payload exceeds MaxFramePayloadSize.
var ErrFrameTooLarge = errors.New("wire: frame payload too large")

// FrameType identifies the kind of inner frame multiplexed into a data
// packet's plaintext.
type FrameType byte

const (
	FramePadding      FrameType = 0x00 // ignored filler
	FrameData         FrameType = 0x01 // inner IP packet
	FrameEpochPropose FrameType = 0x02 // X25519 pub(32) || next_epoch(4)
	FrameEpochAccept  FrameType = 0x03 // X25519 pub(32) || next_epoch(4)
	FramePing         FrameType = 0x04 // nonce(4)
	FramePong         FrameType = 0x05 // echo nonce(4)
	FrameClose        FrameType = 0x06 // code(2) || reason
	FrameKeepalive    FrameType = 0x07 // empty
)

// Frame is one inner unit. Multiple frames share a single encrypted data
// packet, mixing control and data without exposing structure on the wire.
type Frame struct {
	Type    FrameType
	Payload []byte
}

// AppendFrame encodes f (type || big-endian length || payload) onto dst.
func AppendFrame(dst []byte, f Frame) ([]byte, error) {
	if len(f.Payload) > MaxFramePayloadSize {
		return nil, ErrFrameTooLarge
	}
	dst = append(dst, byte(f.Type))
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(f.Payload)))
	dst = append(dst, f.Payload...)
	return dst, nil
}

// ParseFrames decodes every frame in buf in order. Payload slices alias
// buf; copy them if they must outlive it. A truncated frame header or
// payload yields ErrTruncated. An empty buffer yields zero frames.
func ParseFrames(buf []byte) ([]Frame, error) {
	r := newReader(buf)
	var frames []Frame
	for len(r.remaining()) > 0 {
		typ, err := r.byte()
		if err != nil {
			return nil, err
		}
		n, err := r.uint16()
		if err != nil {
			return nil, err
		}
		payload, err := r.bytes(int(n))
		if err != nil {
			return nil, err
		}
		frames = append(frames, Frame{Type: FrameType(typ), Payload: payload})
	}
	return frames, nil
}
