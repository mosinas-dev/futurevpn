package session_test

import (
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// CLOSE from the peer is reported, so the upper layer can drop the session.
func TestSession_CloseReported(t *testing.T) {
	cs, ss, _, _ := establish(t)

	pkt, err := cs.Seal([]wire.Frame{{Type: wire.FrameClose, Payload: []byte{0, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ss.Open(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Closed {
		t.Fatal("CLOSE not reported")
	}
}
