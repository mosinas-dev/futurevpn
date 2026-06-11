package wire

import (
	"encoding/binary"
	"errors"
)

// ErrTruncated indicates a buffer ended before a field could be fully read.
// All wire decoding is bounds-checked: untrusted network input must never
// cause an out-of-range panic.
var ErrTruncated = errors.New("wire: truncated buffer")

// reader is a forward-only, bounds-checked cursor over a byte slice. The
// slices it returns alias the underlying buffer; callers that retain data
// past the buffer's lifetime must copy.
type reader struct {
	b   []byte
	off int
}

func newReader(b []byte) *reader { return &reader{b: b} }

// bytes returns the next n bytes, or ErrTruncated if fewer remain.
func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.b) {
		return nil, ErrTruncated
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s, nil
}

func (r *reader) byte() (byte, error) {
	s, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return s[0], nil
}

func (r *reader) uint16() (uint16, error) {
	s, err := r.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(s), nil
}

func (r *reader) uint32() (uint32, error) {
	s, err := r.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(s), nil
}

// remaining returns the unconsumed tail without advancing.
func (r *reader) remaining() []byte { return r.b[r.off:] }
