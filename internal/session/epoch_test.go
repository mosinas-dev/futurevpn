package session_test

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/session"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// exchange seals one DATA frame on from and opens it on to, asserting the
// payload arrives intact.
func exchange(t *testing.T, from, to *session.Session, msg string) {
	t.Helper()
	pkt, err := from.Seal(dataFrame(msg))
	if err != nil {
		t.Fatalf("seal %q: %v", msg, err)
	}
	rcv, err := to.Open(pkt)
	if err != nil {
		t.Fatalf("open %q: %v", msg, err)
	}
	if len(rcv.Data) != 1 || !bytes.Equal(rcv.Data[0], []byte(msg)) {
		t.Fatalf("exchange %q: got %+v", msg, rcv.Data)
	}
}

// rotate drives a full client-initiated epoch rotation and fails on any
// protocol error.
func rotate(t *testing.T, initiator, responder *session.Session) {
	t.Helper()
	propose, err := initiator.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}
	got, err := responder.Open(propose) // responder advances, emits ACCEPT
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Replies) != 1 {
		t.Fatalf("expected 1 ACCEPT reply, got %d", len(got.Replies))
	}
	if _, err := initiator.Open(got.Replies[0]); err != nil { // initiator advances
		t.Fatal(err)
	}
}

func TestSession_EpochRotation(t *testing.T) {
	cs, ss, _, _ := establish(t)

	exchange(t, cs, ss, "before-c2s")
	exchange(t, ss, cs, "before-s2c")

	if cs.Epoch() != 0 || ss.Epoch() != 0 {
		t.Fatalf("epochs not 0: cs=%d ss=%d", cs.Epoch(), ss.Epoch())
	}

	rotate(t, cs, ss)

	if cs.Epoch() != 1 || ss.Epoch() != 1 {
		t.Fatalf("epochs did not advance: cs=%d ss=%d", cs.Epoch(), ss.Epoch())
	}

	// Data keeps flowing both ways under the new epoch.
	exchange(t, cs, ss, "after-c2s")
	exchange(t, ss, cs, "after-s2c")
}

func TestSession_MultipleRotations(t *testing.T) {
	cs, ss, _, _ := establish(t)
	for i := uint32(1); i <= 5; i++ {
		// Alternate which side initiates.
		if i%2 == 1 {
			rotate(t, cs, ss)
		} else {
			rotate(t, ss, cs)
		}
		if cs.Epoch() != i || ss.Epoch() != i {
			t.Fatalf("round %d: cs=%d ss=%d", i, cs.Epoch(), ss.Epoch())
		}
		exchange(t, cs, ss, "ping")
		exchange(t, ss, cs, "pong")
	}
}

// A packet sealed under the old epoch but delivered after the receiver has
// rotated must still open via the retained previous-epoch slot.
func TestSession_DrainsOldEpochAfterRotation(t *testing.T) {
	cs, ss, _, _ := establish(t)

	// Client seals an old-epoch packet that we hold back.
	oldPkt, err := cs.Seal(dataFrame("in-flight"))
	if err != nil {
		t.Fatal(err)
	}

	rotate(t, cs, ss) // both advance to epoch 1

	// Now deliver the stranded epoch-0 packet to the server.
	rcv, err := ss.Open(oldPkt)
	if err != nil {
		t.Fatalf("old-epoch packet dropped: %v", err)
	}
	if len(rcv.Data) != 1 || !bytes.Equal(rcv.Data[0], []byte("in-flight")) {
		t.Fatalf("drained packet wrong: %+v", rcv.Data)
	}
}

// PING is answered with a PONG reply packet and never surfaces as data.
func TestSession_PingPong(t *testing.T) {
	cs, ss, _, _ := establish(t)
	ping, err := cs.Seal([]wire.Frame{{Type: wire.FramePing, Payload: []byte{1, 2, 3, 4}}})
	if err != nil {
		t.Fatal(err)
	}
	rcv, err := ss.Open(ping)
	if err != nil {
		t.Fatal(err)
	}
	if len(rcv.Data) != 0 {
		t.Fatal("PING surfaced as data")
	}
	if len(rcv.Replies) != 1 {
		t.Fatalf("expected a PONG reply, got %d replies", len(rcv.Replies))
	}
	// The PONG is a normal packet the client can open without error.
	if _, err := cs.Open(rcv.Replies[0]); err != nil {
		t.Fatalf("client could not open PONG: %v", err)
	}
}

// Simultaneous proposals converge: exactly the loser emits an ACCEPT, both
// reach the same next epoch, and data still flows.
func TestSession_SimultaneousProposeTieBreak(t *testing.T) {
	cs, ss, clientPub, serverPub := establish(t)

	cp, err := cs.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ss.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}

	clientWins := bytes.Compare(clientPub, serverPub) < 0

	csSawSp, err := cs.Open(sp) // client sees server's proposal
	if err != nil {
		t.Fatal(err)
	}
	ssSawCp, err := ss.Open(cp) // server sees client's proposal
	if err != nil {
		t.Fatal(err)
	}

	// The winner ignores the peer proposal (no reply); the loser accepts.
	if clientWins {
		if len(csSawSp.Replies) != 0 {
			t.Fatal("winner (client) should not reply")
		}
		if len(ssSawCp.Replies) != 1 {
			t.Fatal("loser (server) should emit ACCEPT")
		}
		if _, err := cs.Open(ssSawCp.Replies[0]); err != nil {
			t.Fatal(err)
		}
	} else {
		if len(ssSawCp.Replies) != 0 {
			t.Fatal("winner (server) should not reply")
		}
		if len(csSawSp.Replies) != 1 {
			t.Fatal("loser (client) should emit ACCEPT")
		}
		if _, err := ss.Open(csSawSp.Replies[0]); err != nil {
			t.Fatal(err)
		}
	}

	if cs.Epoch() != 1 || ss.Epoch() != 1 {
		t.Fatalf("did not converge to epoch 1: cs=%d ss=%d", cs.Epoch(), ss.Epoch())
	}
	exchange(t, cs, ss, "post-tiebreak-c2s")
	exchange(t, ss, cs, "post-tiebreak-s2c")
}

// ProposeEpoch refuses a second concurrent proposal.
func TestSession_ProposeWhilePendingRejected(t *testing.T) {
	cs, _, _, _ := establish(t)
	if _, err := cs.ProposeEpoch(); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.ProposeEpoch(); err != session.ErrEpochInProgress {
		t.Fatalf("expected ErrEpochInProgress, got %v", err)
	}
}
