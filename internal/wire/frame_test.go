package wire_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func mustAppendFrame(t *testing.T, dst []byte, f wire.Frame) []byte {
	t.Helper()
	out, err := wire.AppendFrame(dst, f)
	if err != nil {
		t.Fatalf("AppendFrame(%#x): %v", f.Type, err)
	}
	return out
}

func TestFrame_SingleRoundTrip(t *testing.T) {
	f := wire.Frame{Type: wire.FrameData, Payload: []byte("inner ip packet")}
	buf := mustAppendFrame(t, nil, f)

	got, err := wire.ParseFrames(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d frames, want 1", len(got))
	}
	if got[0].Type != f.Type || !bytes.Equal(got[0].Payload, f.Payload) {
		t.Fatalf("frame = %+v, want %+v", got[0], f)
	}
}

// Multiple frames of different types multiplex into one buffer and parse
// back in order — the core property of the frame layer.
func TestFrame_MultiplexRoundTrip(t *testing.T) {
	in := []wire.Frame{
		{Type: wire.FrameData, Payload: []byte("packet-A")},
		{Type: wire.FrameKeepalive, Payload: nil},
		{Type: wire.FramePing, Payload: []byte{0, 0, 0, 7}},
		{Type: wire.FrameData, Payload: []byte("packet-B")},
	}
	var buf []byte
	for _, f := range in {
		buf = mustAppendFrame(t, buf, f)
	}

	got, err := wire.ParseFrames(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(in) {
		t.Fatalf("got %d frames, want %d", len(got), len(in))
	}
	for i := range in {
		if got[i].Type != in[i].Type || !bytes.Equal(got[i].Payload, in[i].Payload) {
			t.Errorf("frame %d = %+v, want %+v", i, got[i], in[i])
		}
	}
}

func TestFrame_EmptyPayload(t *testing.T) {
	buf := mustAppendFrame(t, nil, wire.Frame{Type: wire.FrameKeepalive})
	if len(buf) != wire.FrameHeaderSize {
		t.Fatalf("empty frame size = %d, want %d", len(buf), wire.FrameHeaderSize)
	}
	got, err := wire.ParseFrames(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != wire.FrameKeepalive || len(got[0].Payload) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestFrame_ParseEmptyBuffer(t *testing.T) {
	got, err := wire.ParseFrames(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected zero frames, got %d", len(got))
	}
}

func TestFrame_LengthBigEndian(t *testing.T) {
	buf := mustAppendFrame(t, nil, wire.Frame{Type: wire.FrameData, Payload: make([]byte, 0x0102)})
	// type(1) then length(2) big-endian
	if buf[1] != 0x01 || buf[2] != 0x02 {
		t.Fatalf("length bytes = %x %x, want 01 02", buf[1], buf[2])
	}
}

func TestFrame_ParseTruncatedHeader(t *testing.T) {
	// type present, length field cut short
	if _, err := wire.ParseFrames([]byte{byte(wire.FrameData), 0x00}); !errors.Is(err, wire.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}

func TestFrame_ParseTruncatedPayload(t *testing.T) {
	// declares 5-byte payload, supplies 2
	buf := []byte{byte(wire.FrameData), 0x00, 0x05, 0xAA, 0xBB}
	if _, err := wire.ParseFrames(buf); !errors.Is(err, wire.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}

func TestFrame_AppendRejectsOversizePayload(t *testing.T) {
	big := make([]byte, wire.MaxFramePayloadSize+1)
	if _, err := wire.AppendFrame(nil, wire.Frame{Type: wire.FrameData, Payload: big}); !errors.Is(err, wire.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestFrame_MaxSizePayloadRoundTrips(t *testing.T) {
	big := bytes.Repeat([]byte{0x5A}, wire.MaxFramePayloadSize)
	buf := mustAppendFrame(t, nil, wire.Frame{Type: wire.FrameData, Payload: big})
	got, err := wire.ParseFrames(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Payload, big) {
		t.Fatal("max-size payload did not round-trip")
	}
}
