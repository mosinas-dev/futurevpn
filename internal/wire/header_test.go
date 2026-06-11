package wire_test

import (
	"errors"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func TestHeader_RoundTrip(t *testing.T) {
	for _, typ := range []wire.MsgType{
		wire.MsgInit, wire.MsgChallenge, wire.MsgRespond, wire.MsgConfirm,
	} {
		buf := wire.AppendHeader(nil, typ)
		if len(buf) != wire.HeaderSize {
			t.Fatalf("header size = %d, want %d", len(buf), wire.HeaderSize)
		}
		got, rest, err := wire.ParseHeader(buf)
		if err != nil {
			t.Fatalf("ParseHeader(%#x): %v", typ, err)
		}
		if got != typ {
			t.Fatalf("type = %#x, want %#x", got, typ)
		}
		if len(rest) != 0 {
			t.Fatalf("rest = %v, want empty", rest)
		}
	}
}

func TestHeader_ParseReturnsRemainder(t *testing.T) {
	buf := wire.AppendHeader(nil, wire.MsgInit)
	buf = append(buf, 0xDE, 0xAD)
	_, rest, err := wire.ParseHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 2 || rest[0] != 0xDE || rest[1] != 0xAD {
		t.Fatalf("rest = %v, want [0xDE 0xAD]", rest)
	}
}

func TestHeader_RejectsBadMagic(t *testing.T) {
	buf := wire.AppendHeader(nil, wire.MsgInit)
	buf[0] = 0x00
	if _, _, err := wire.ParseHeader(buf); !errors.Is(err, wire.ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}
}

func TestHeader_RejectsBadVersion(t *testing.T) {
	buf := wire.AppendHeader(nil, wire.MsgInit)
	buf[2] = 0x99
	if _, _, err := wire.ParseHeader(buf); !errors.Is(err, wire.ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}
}

func TestHeader_RejectsUnknownType(t *testing.T) {
	buf := wire.AppendHeader(nil, wire.MsgInit)
	buf[3] = 0x7F
	if _, _, err := wire.ParseHeader(buf); !errors.Is(err, wire.ErrUnknownType) {
		t.Fatalf("expected ErrUnknownType, got %v", err)
	}
}

func TestHeader_RejectsTruncated(t *testing.T) {
	if _, _, err := wire.ParseHeader([]byte{0x47, 0x52}); !errors.Is(err, wire.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}
