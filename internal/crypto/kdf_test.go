package crypto_test

import (
	"bytes"
	"testing"

	"github.com/aleksandrmosin/futurevpn/internal/crypto"
)

func TestDerive_Deterministic(t *testing.T) {
	a := crypto.Derive("test", [][]byte{[]byte("input")}, 32)
	b := crypto.Derive("test", [][]byte{[]byte("input")}, 32)
	if !bytes.Equal(a, b) {
		t.Fatalf("Derive is not deterministic: %x vs %x", a, b)
	}
}

func TestDerive_OutputLength(t *testing.T) {
	for _, n := range []int{1, 16, 32, 64, 128, 1024} {
		out := crypto.Derive("test", nil, n)
		if len(out) != n {
			t.Errorf("expected len %d, got %d", n, len(out))
		}
	}
}

func TestDerive_LabelChangesOutput(t *testing.T) {
	a := crypto.Derive("label-a", [][]byte{[]byte("x")}, 32)
	b := crypto.Derive("label-b", [][]byte{[]byte("x")}, 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different labels produced same output")
	}
}

func TestDerive_InputChangesOutput(t *testing.T) {
	a := crypto.Derive("L", [][]byte{[]byte("x")}, 32)
	b := crypto.Derive("L", [][]byte{[]byte("y")}, 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different inputs produced same output")
	}
}

// TestDerive_LengthPrefixingPreventsCollision: without length-prefixing,
// ("ab","c") and ("a","bc") would hash identically because both concat
// to "abc". The length prefix must make them distinct.
func TestDerive_LengthPrefixingPreventsCollision(t *testing.T) {
	a := crypto.Derive("L", [][]byte{[]byte("ab"), []byte("c")}, 32)
	b := crypto.Derive("L", [][]byte{[]byte("a"), []byte("bc")}, 32)
	if bytes.Equal(a, b) {
		t.Fatalf("length-prefix did not prevent collision")
	}
}

func TestDerive_NilInputsEqualsEmptyInputs(t *testing.T) {
	a := crypto.Derive("L", nil, 32)
	b := crypto.Derive("L", [][]byte{}, 32)
	if !bytes.Equal(a, b) {
		t.Fatalf("nil and empty input slice should be equivalent")
	}
}

// TestDerive_EmptyInputDistinguishedFromNoInput: writing a zero-length
// prefix for an empty slice differs from writing nothing at all.
func TestDerive_EmptyInputDistinguishedFromNoInput(t *testing.T) {
	a := crypto.Derive("L", nil, 32)
	b := crypto.Derive("L", [][]byte{nil}, 32)
	if bytes.Equal(a, b) {
		t.Fatalf("no input vs one empty input should differ")
	}
}

func TestDerive_DomainSeparatorBetweenLabelAndInput(t *testing.T) {
	// "lab" + first input "el" should not collide with label "label" +
	// empty first input, because of the 0x00 separator after the label.
	a := crypto.Derive("lab", [][]byte{[]byte("el")}, 32)
	b := crypto.Derive("label", [][]byte{[]byte("")}, 32)
	if bytes.Equal(a, b) {
		t.Fatalf("missing label/input domain separator")
	}
}

func BenchmarkDerive_32(b *testing.B) {
	in := [][]byte{[]byte("00112233445566778899aabbccddeeff")}
	for b.Loop() {
		_ = crypto.Derive("ГРАНЬ-data", in, 32)
	}
}
