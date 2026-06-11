package wire

import "errors"

// HeaderSize is the length of the common handshake header in bytes:
// magic(2) || version(1) || type(1). Data packets carry no header.
const HeaderSize = 4

// Protocol magic and version. The magic bytes spell "GR" (ГРАНЬ).
var magic = [2]byte{0x47, 0x52}

// ProtocolVersion is the single supported version. There is no negotiation,
// so a mismatch is a hard failure rather than a downgrade opportunity.
const ProtocolVersion = 0x01

// MsgType identifies a handshake message.
type MsgType byte

const (
	MsgInit      MsgType = 0x10
	MsgChallenge MsgType = 0x11
	MsgRespond   MsgType = 0x12
	MsgConfirm   MsgType = 0x13
)

func (t MsgType) valid() bool {
	switch t {
	case MsgInit, MsgChallenge, MsgRespond, MsgConfirm:
		return true
	default:
		return false
	}
}

// Header parsing errors.
var (
	ErrBadMagic    = errors.New("wire: bad magic")
	ErrBadVersion  = errors.New("wire: unsupported version")
	ErrUnknownType = errors.New("wire: unknown message type")
)

// AppendHeader appends the common handshake header for typ to dst.
func AppendHeader(dst []byte, typ MsgType) []byte {
	dst = append(dst, magic[0], magic[1], ProtocolVersion, byte(typ))
	return dst
}

// ParseHeader validates the magic, version, and type at the front of buf
// and returns the message type along with the remaining bytes.
func ParseHeader(buf []byte) (MsgType, []byte, error) {
	if len(buf) < HeaderSize {
		return 0, nil, ErrTruncated
	}
	if buf[0] != magic[0] || buf[1] != magic[1] {
		return 0, nil, ErrBadMagic
	}
	if buf[2] != ProtocolVersion {
		return 0, nil, ErrBadVersion
	}
	typ := MsgType(buf[3])
	if !typ.valid() {
		return 0, nil, ErrUnknownType
	}
	return typ, buf[HeaderSize:], nil
}
