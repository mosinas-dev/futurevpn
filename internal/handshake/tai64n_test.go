package handshake

import (
	"testing"
	"time"
)

var refTime = time.Date(2026, 6, 12, 12, 0, 0, 123456789, time.UTC)

func TestTimestamp_RoundTrip(t *testing.T) {
	ts := encodeTimestamp(refTime)
	got, err := ts.time()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(refTime) {
		t.Fatalf("round-trip = %v, want %v", got, refTime)
	}
}

func TestTimestamp_Size(t *testing.T) {
	if len(encodeTimestamp(refTime)) != timestampSize {
		t.Fatalf("timestamp size = %d, want %d", len(encodeTimestamp(refTime)), timestampSize)
	}
}

// The TAI64 external label is >= 2^62; anything below is malformed.
func TestTimestamp_RejectsLabelBelowEpoch(t *testing.T) {
	var ts Timestamp // all zero -> label 0 < 2^62
	if _, err := ts.time(); err == nil {
		t.Fatal("decoded a label below the TAI64 epoch")
	}
}

func TestTimestamp_RejectsBadNanoseconds(t *testing.T) {
	ts := encodeTimestamp(refTime)
	// stuff nanoseconds field with >= 1e9
	ts[8], ts[9], ts[10], ts[11] = 0xFF, 0xFF, 0xFF, 0xFF
	if _, err := ts.time(); err == nil {
		t.Fatal("decoded out-of-range nanoseconds")
	}
}

func TestTimestamp_FreshWithinWindow(t *testing.T) {
	ts := encodeTimestamp(refTime)
	if !timestampFresh(ts, refTime.Add(2*time.Minute), maxClockSkew) {
		t.Fatal("rejected a timestamp 2 min old")
	}
}

func TestTimestamp_RejectsStalePast(t *testing.T) {
	ts := encodeTimestamp(refTime)
	if timestampFresh(ts, refTime.Add(6*time.Minute), maxClockSkew) {
		t.Fatal("accepted a 6-min-old timestamp")
	}
}

func TestTimestamp_RejectsFarFuture(t *testing.T) {
	ts := encodeTimestamp(refTime)
	if timestampFresh(ts, refTime.Add(-6*time.Minute), maxClockSkew) {
		t.Fatal("accepted a timestamp 6 min in the future")
	}
}

func TestTimestamp_BoundaryInclusive(t *testing.T) {
	ts := encodeTimestamp(refTime)
	if !timestampFresh(ts, refTime.Add(maxClockSkew), maxClockSkew) {
		t.Fatal("rejected a timestamp exactly at the window edge")
	}
}

func TestTimestamp_FreshRejectsMalformed(t *testing.T) {
	var ts Timestamp // label below epoch
	if timestampFresh(ts, refTime, maxClockSkew) {
		t.Fatal("malformed timestamp treated as fresh")
	}
}
