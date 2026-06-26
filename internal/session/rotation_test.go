package session_test

import "testing"

// The loop that drives a tunnel decides when to rotate, so the session has
// to say how much of the current epoch it has spent.
func TestSession_SendCounterTracksPackets(t *testing.T) {
	cs, ss, _, _ := establish(t)

	if cs.SendCounter() != 0 {
		t.Fatalf("fresh session at counter %d", cs.SendCounter())
	}
	for i := range 3 {
		exchange(t, cs, ss, "packet")
		if got := cs.SendCounter(); got != uint32(i+1) {
			t.Fatalf("after %d packets counter is %d", i+1, got)
		}
	}
}

func TestSession_SendCounterResetsOnRotation(t *testing.T) {
	cs, ss, _, _ := establish(t)
	exchange(t, cs, ss, "packet")
	rotate(t, cs, ss)

	// The new epoch starts its own counter: that is the whole point of
	// rotating before the old one runs out.
	if cs.SendCounter() != 0 {
		t.Fatalf("counter %d after rotation", cs.SendCounter())
	}
}

// A proposal already in flight must not be re-proposed on every trigger,
// so the session reports whether one is outstanding.
func TestSession_RekeyPending(t *testing.T) {
	cs, ss, _, _ := establish(t)
	if cs.RekeyPending() {
		t.Fatal("fresh session has a proposal pending")
	}

	propose, err := cs.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}
	if !cs.RekeyPending() {
		t.Fatal("proposal not reported as pending")
	}

	got, err := ss.Open(propose)
	if err != nil {
		t.Fatal(err)
	}
	if ss.RekeyPending() {
		t.Fatal("responder reports a pending proposal of its own")
	}
	if _, err := cs.Open(got.Replies[0]); err != nil {
		t.Fatal(err)
	}
	if cs.RekeyPending() {
		t.Fatal("accepted proposal still pending")
	}
}
