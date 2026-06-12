package handshake

import (
	"bytes"
	"testing"
)

func TestTranscript_FreshIsDeterministic(t *testing.T) {
	a := newTranscript()
	b := newTranscript()
	if !bytes.Equal(a.sum(), b.sum()) {
		t.Fatal("two fresh transcripts differ")
	}
}

func TestTranscript_MixChangesHash(t *testing.T) {
	tr := newTranscript()
	before := tr.sum()
	tr.mix([]byte("INIT bytes"))
	if bytes.Equal(before, tr.sum()) {
		t.Fatal("mix did not change the hash")
	}
}

func TestTranscript_DeterministicSequence(t *testing.T) {
	a := newTranscript()
	a.mix([]byte("one"))
	a.mix([]byte("two"))

	b := newTranscript()
	b.mix([]byte("one"))
	b.mix([]byte("two"))

	if !bytes.Equal(a.sum(), b.sum()) {
		t.Fatal("same mix sequence produced different hashes")
	}
}

// Order must matter: the transcript binds the sequence of bytes, so
// reordering messages must yield a different hash.
func TestTranscript_OrderSensitive(t *testing.T) {
	a := newTranscript()
	a.mix([]byte("alpha"))
	a.mix([]byte("beta"))

	b := newTranscript()
	b.mix([]byte("beta"))
	b.mix([]byte("alpha"))

	if bytes.Equal(a.sum(), b.sum()) {
		t.Fatal("transcript is not order-sensitive")
	}
}

// Concatenation must not collide: mix("ab") then mix("c") must differ from
// mix("a") then mix("bc"), or boundaries between messages could be forged.
func TestTranscript_BoundaryInjective(t *testing.T) {
	a := newTranscript()
	a.mix([]byte("ab"))
	a.mix([]byte("c"))

	b := newTranscript()
	b.mix([]byte("a"))
	b.mix([]byte("bc"))

	if bytes.Equal(a.sum(), b.sum()) {
		t.Fatal("transcript boundaries are not injective")
	}
}

func TestTranscript_SumReturnsCopy(t *testing.T) {
	tr := newTranscript()
	s := tr.sum()
	s[0] ^= 0xFF
	if bytes.Equal(s, tr.sum()) {
		t.Fatal("sum returned an aliased slice; mutation leaked")
	}
}

func TestTranscript_SumLength(t *testing.T) {
	if n := len(newTranscript().sum()); n != transcriptSize {
		t.Fatalf("sum len = %d, want %d", n, transcriptSize)
	}
}
