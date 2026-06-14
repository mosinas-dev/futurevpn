package session

import (
	"math"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// When the send counter is exhausted (would wrap), Seal must refuse rather
// than reuse a counter — that would repeat a per-packet key. An epoch
// advance is the intended remedy.
func TestSession_CounterExhaustion(t *testing.T) {
	s := &Session{}
	s.send.chainKey = [32]byte(chain(1))
	s.send.counter = math.MaxUint32
	if _, err := s.Seal([]wire.Frame{{Type: wire.FrameKeepalive}}); err != ErrCounterExhausted {
		t.Fatalf("expected ErrCounterExhausted, got %v", err)
	}
}
