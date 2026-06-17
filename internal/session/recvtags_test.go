package session_test

import (
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// The server demultiplexes inbound packets by channel tag, so a session's
// current recv tag must equal the tag the peer stamps when it seals.
func TestSession_RecvTagMatchesPeerSeal(t *testing.T) {
	cs, ss, _, _ := establish(t)
	pkt, err := cs.Seal(dataFrame("x"))
	if err != nil {
		t.Fatal(err)
	}
	var sealed wire.ChannelTag
	copy(sealed[:], pkt[:wire.ChannelTagSize])

	tags := ss.RecvTags()
	if len(tags) != 1 || tags[0] != sealed {
		t.Fatalf("recv tags %v do not match sealed tag %x", tags, sealed)
	}
}

// During the post-rotation grace period both the current and previous recv
// tags must be demuxable.
func TestSession_RecvTagsIncludesPrevDuringGrace(t *testing.T) {
	cs, ss, _, _ := establish(t)

	// A packet sealed under epoch 0, held back across the rotation.
	oldPkt, err := cs.Seal(dataFrame("old"))
	if err != nil {
		t.Fatal(err)
	}
	var oldTag wire.ChannelTag
	copy(oldTag[:], oldPkt[:wire.ChannelTagSize])

	rotate(t, cs, ss)

	tags := ss.RecvTags()
	if len(tags) != 2 {
		t.Fatalf("expected current+previous tags, got %d", len(tags))
	}
	// The previous-epoch tag must be present so the stranded packet routes.
	found := false
	for _, tg := range tags {
		if tg == oldTag {
			found = true
		}
	}
	if !found {
		t.Fatal("previous-epoch recv tag not exposed during grace")
	}
}
