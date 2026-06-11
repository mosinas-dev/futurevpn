package wire_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

func tag12(b byte) wire.ChannelTag {
	var t wire.ChannelTag
	for i := range t {
		t[i] = b
	}
	return t
}

func TestDataHeader_RoundTrip(t *testing.T) {
	h := wire.DataHeader{Tag: tag12(0xAB), Counter: 0x01020304}
	body := []byte("sealed ciphertext + tag")

	buf := h.Append(nil)
	buf = append(buf, body...)

	got, gotBody, err := wire.ParseDataHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != h {
		t.Fatalf("header = %+v, want %+v", got, h)
	}
	if !bytes.Equal(gotBody, body) {
		t.Fatalf("body = %q, want %q", gotBody, body)
	}
}

func TestDataHeader_Size(t *testing.T) {
	buf := wire.DataHeader{}.Append(nil)
	if len(buf) != wire.DataHeaderSize {
		t.Fatalf("header size = %d, want %d", len(buf), wire.DataHeaderSize)
	}
}

// The counter is the AEAD nonce source and must be big-endian on the wire.
func TestDataHeader_CounterBigEndian(t *testing.T) {
	buf := wire.DataHeader{Tag: tag12(0), Counter: 0x01020304}.Append(nil)
	want := []byte{0x01, 0x02, 0x03, 0x04}
	if !bytes.Equal(buf[wire.ChannelTagSize:wire.DataHeaderSize], want) {
		t.Fatalf("counter bytes = %v, want %v", buf[wire.ChannelTagSize:], want)
	}
}

func TestDataHeader_EmptyBody(t *testing.T) {
	buf := wire.DataHeader{Tag: tag12(1), Counter: 5}.Append(nil)
	_, body, err := wire.ParseDataHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 0 {
		t.Fatalf("expected empty body, got %d bytes", len(body))
	}
}

func TestDataHeader_Truncated(t *testing.T) {
	for _, n := range []int{0, 1, 11, 15} {
		if _, _, err := wire.ParseDataHeader(make([]byte, n)); !errors.Is(err, wire.ErrTruncated) {
			t.Errorf("len %d: expected ErrTruncated, got %v", n, err)
		}
	}
}

// AAD for the data AEAD is exactly the 16-byte header prefix; confirm the
// caller can slice it directly off the packet.
func TestDataHeader_PrefixIsAAD(t *testing.T) {
	h := wire.DataHeader{Tag: tag12(0x7E), Counter: 42}
	buf := h.Append(nil)
	buf = append(buf, 0xFF, 0xEE)
	rebuilt := h.Append(nil)
	if !bytes.Equal(buf[:wire.DataHeaderSize], rebuilt) {
		t.Fatal("first 16 bytes are not a stable header prefix")
	}
}
