package wire_test

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// FuzzParseHeader: arbitrary input must never panic.
func FuzzParseHeader(f *testing.F) {
	f.Add([]byte{0x47, 0x52, 0x01, 0x10})
	f.Add([]byte{0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = wire.ParseHeader(data)
	})
}

// FuzzParseFrames: never panic, and any accepted buffer must re-encode to
// an identical byte sequence (parsing consumes the whole buffer exactly).
func FuzzParseFrames(f *testing.F) {
	good, _ := wire.AppendFrame(nil, wire.Frame{Type: wire.FrameData, Payload: []byte("abc")})
	f.Add(good)
	f.Add([]byte{0x01, 0x00, 0x05, 0xAA}) // truncated payload
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		frames, err := wire.ParseFrames(data)
		if err != nil {
			return
		}
		var re []byte
		for _, fr := range frames {
			re, err = wire.AppendFrame(re, fr)
			if err != nil {
				t.Fatalf("re-encode of accepted frame failed: %v", err)
			}
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted frames did not re-encode identically:\n in=%x\nout=%x", data, re)
		}
	})
}

// canonical asserts that an accepted message re-encodes to the exact input.
func canonical(t *testing.T, in []byte, reencoded []byte) {
	t.Helper()
	if !bytes.Equal(in, reencoded) {
		t.Fatalf("accepted message not canonical:\n in=%x\nout=%x", in, reencoded)
	}
}

func FuzzDecodeInit(f *testing.F) {
	f.Add(sampleInit().Encode(nil))
	f.Add([]byte{0x47, 0x52, 0x01, 0x10})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := wire.DecodeInit(data)
		if err != nil {
			return
		}
		canonical(t, data, m.Encode(nil))
	})
}

func FuzzDecodeChallenge(f *testing.F) {
	c := new(wire.Challenge)
	c.Difficulty = 18
	f.Add(c.Encode(nil))
	f.Add([]byte{0x47, 0x52, 0x01, 0x11})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := wire.DecodeChallenge(data)
		if err != nil {
			return
		}
		canonical(t, data, m.Encode(nil))
	})
}

func FuzzDecodeRespond(f *testing.F) {
	f.Add(sampleRespond().Encode(nil))
	f.Add([]byte{0x47, 0x52, 0x01, 0x12})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := wire.DecodeRespond(data)
		if err != nil {
			return
		}
		canonical(t, data, m.Encode(nil))
	})
}

func FuzzDecodeConfirm(f *testing.F) {
	f.Add(new(wire.Confirm).Encode(nil))
	f.Add([]byte{0x47, 0x52, 0x01, 0x13})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := wire.DecodeConfirm(data)
		if err != nil {
			return
		}
		canonical(t, data, m.Encode(nil))
	})
}
