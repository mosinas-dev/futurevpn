package handshake

import (
	"encoding/binary"
	"errors"
	"time"
)

const (
	timestampSize = 12

	// tai64Base is the TAI64 external label for 1970-01-01 00:00:00.
	// Seconds are encoded as tai64Base + Unix seconds. The TAI−UTC leap
	// offset is deliberately ignored: both peers use the same convention
	// and only a ±5-minute freshness window is checked, so the constant
	// offset cancels.
	tai64Base = uint64(1) << 62

	// maxClockSkew bounds how far a handshake timestamp may sit from local
	// time before it is rejected as replayed or out of sync.
	maxClockSkew = 5 * time.Minute
)

var errBadTimestamp = errors.New("handshake: malformed timestamp")

// Timestamp is a 12-byte TAI64N value: 8-byte seconds label || 4-byte
// nanoseconds.
type Timestamp [timestampSize]byte

// encodeTimestamp encodes t in TAI64N form.
func encodeTimestamp(t time.Time) Timestamp {
	var ts Timestamp
	binary.BigEndian.PutUint64(ts[:8], tai64Base+uint64(t.Unix()))
	binary.BigEndian.PutUint32(ts[8:], uint32(t.Nanosecond()))
	return ts
}

// time decodes the timestamp, rejecting a label below the TAI64 epoch or
// nanoseconds outside [0, 1e9).
func (ts Timestamp) time() (time.Time, error) {
	label := binary.BigEndian.Uint64(ts[:8])
	if label < tai64Base {
		return time.Time{}, errBadTimestamp
	}
	nanos := binary.BigEndian.Uint32(ts[8:])
	if nanos >= 1_000_000_000 {
		return time.Time{}, errBadTimestamp
	}
	secs := int64(label - tai64Base)
	return time.Unix(secs, int64(nanos)).UTC(), nil
}

// timestampFresh reports whether ts lies within window of now in either
// direction. A malformed timestamp is never fresh.
func timestampFresh(ts Timestamp, now time.Time, window time.Duration) bool {
	t, err := ts.time()
	if err != nil {
		return false
	}
	d := now.Sub(t)
	if d < 0 {
		d = -d
	}
	return d <= window
}
