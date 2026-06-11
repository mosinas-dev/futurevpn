package wire

import (
	"errors"
	"testing"
)

func TestReader_BytesSequential(t *testing.T) {
	r := newReader([]byte{1, 2, 3, 4, 5})
	a, err := r.bytes(2)
	if err != nil {
		t.Fatal(err)
	}
	if a[0] != 1 || a[1] != 2 {
		t.Fatalf("first read = %v, want [1 2]", a)
	}
	b, err := r.bytes(3)
	if err != nil {
		t.Fatal(err)
	}
	if b[0] != 3 || b[2] != 5 {
		t.Fatalf("second read = %v, want [3 4 5]", b)
	}
}

func TestReader_BytesTruncated(t *testing.T) {
	r := newReader([]byte{1, 2})
	if _, err := r.bytes(3); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
}

func TestReader_BytesNegative(t *testing.T) {
	r := newReader([]byte{1, 2})
	if _, err := r.bytes(-1); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated on negative, got %v", err)
	}
}

func TestReader_Integers(t *testing.T) {
	r := newReader([]byte{
		0xAA,       // byte
		0x01, 0x02, // uint16
		0x00, 0x00, 0x01, 0x00, // uint32
	})
	if v, err := r.byte(); err != nil || v != 0xAA {
		t.Fatalf("byte = %#x err %v", v, err)
	}
	if v, err := r.uint16(); err != nil || v != 0x0102 {
		t.Fatalf("uint16 = %#x err %v", v, err)
	}
	if v, err := r.uint32(); err != nil || v != 0x00000100 {
		t.Fatalf("uint32 = %#x err %v", v, err)
	}
}

func TestReader_IntegerTruncation(t *testing.T) {
	if _, err := newReader([]byte{}).byte(); !errors.Is(err, ErrTruncated) {
		t.Error("byte on empty should truncate")
	}
	if _, err := newReader([]byte{1}).uint16(); !errors.Is(err, ErrTruncated) {
		t.Error("uint16 on 1 byte should truncate")
	}
	if _, err := newReader([]byte{1, 2, 3}).uint32(); !errors.Is(err, ErrTruncated) {
		t.Error("uint32 on 3 bytes should truncate")
	}
}

func TestReader_Remaining(t *testing.T) {
	r := newReader([]byte{1, 2, 3, 4})
	_, _ = r.bytes(1)
	rem := r.remaining()
	if len(rem) != 3 || rem[0] != 2 {
		t.Fatalf("remaining = %v, want [2 3 4]", rem)
	}
}
