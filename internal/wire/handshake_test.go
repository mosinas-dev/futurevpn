package wire_test

import (
	"errors"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func fill(b []byte, seed byte) {
	for i := range b {
		b[i] = seed + byte(i)
	}
}

func sampleInit() *wire.Init {
	m := new(wire.Init)
	fill(m.NonceC[:], 1)
	fill(m.PowSol[:], 2)
	fill(m.EphDH[:], 3)
	fill(m.EphMLKEM[:], 4)
	fill(m.Timestamp[:], 5)
	return m
}

func sampleRespond() *wire.Respond {
	m := new(wire.Respond)
	fill(m.EphDH[:], 6)
	fill(m.CtMLKEM[:], 7)
	fill(m.EncSigID[:], 8)
	return m
}

func TestInit_RoundTripAndSize(t *testing.T) {
	m := sampleInit()
	buf := m.Encode(nil)
	if len(buf) != wire.InitSize {
		t.Fatalf("INIT size = %d, want %d", len(buf), wire.InitSize)
	}
	got, err := wire.DecodeInit(buf)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *m {
		t.Fatal("INIT round-trip mismatch")
	}
}

func TestChallenge_RoundTripAndSize(t *testing.T) {
	m := new(wire.Challenge)
	fill(m.NonceS[:], 9)
	m.Difficulty = 20
	buf := m.Encode(nil)
	if len(buf) != wire.ChallengeSize {
		t.Fatalf("CHALLENGE size = %d, want %d", len(buf), wire.ChallengeSize)
	}
	got, err := wire.DecodeChallenge(buf)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *m {
		t.Fatal("CHALLENGE round-trip mismatch")
	}
}

func TestRespond_RoundTripAndSize(t *testing.T) {
	m := sampleRespond()
	buf := m.Encode(nil)
	if len(buf) != wire.RespondSize {
		t.Fatalf("RESPOND size = %d, want %d", len(buf), wire.RespondSize)
	}
	got, err := wire.DecodeRespond(buf)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *m {
		t.Fatal("RESPOND round-trip mismatch")
	}
}

func TestConfirm_RoundTripAndSize(t *testing.T) {
	m := new(wire.Confirm)
	fill(m.EncSigID[:], 10)
	buf := m.Encode(nil)
	if len(buf) != wire.ConfirmSize {
		t.Fatalf("CONFIRM size = %d, want %d", len(buf), wire.ConfirmSize)
	}
	got, err := wire.DecodeConfirm(buf)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *m {
		t.Fatal("CONFIRM round-trip mismatch")
	}
}

func TestDecode_RejectsTruncated(t *testing.T) {
	full := sampleInit().Encode(nil)
	if _, err := wire.DecodeInit(full[:len(full)-1]); !errors.Is(err, wire.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}

func TestDecode_RejectsTrailingData(t *testing.T) {
	full := append(sampleInit().Encode(nil), 0xFF)
	if _, err := wire.DecodeInit(full); !errors.Is(err, wire.ErrTrailingData) {
		t.Fatalf("expected ErrTrailingData, got %v", err)
	}
}

// A decoder must refuse a correctly-framed message of the wrong type, so a
// CONFIRM cannot be fed to the INIT path.
func TestDecode_RejectsWrongType(t *testing.T) {
	confirm := new(wire.Confirm).Encode(nil)
	if _, err := wire.DecodeInit(confirm); !errors.Is(err, wire.ErrWrongType) {
		t.Fatalf("expected ErrWrongType, got %v", err)
	}
}

// The type byte off the wire routes to the matching decoder.
func TestParseHeader_RoutesToDecoder(t *testing.T) {
	buf := sampleRespond().Encode(nil)
	typ, _, err := wire.ParseHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if typ != wire.MsgRespond {
		t.Fatalf("type = %#x, want MsgRespond", typ)
	}
}
