package session_test

import (
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/session"
)

// A resent proposal gets the lost ACCEPT again instead of being ignored as stale.
func TestSession_LostAcceptRecoveredByResend(t *testing.T) {
	cs, ss, _, _ := establish(t)

	propose, err := cs.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Open(propose); err != nil { // ACCEPT is lost on the way back
		t.Fatal(err)
	}

	again, err := cs.ResendProposal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ss.Open(again)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Replies) != 1 {
		t.Fatalf("expected the ACCEPT again, got %d replies", len(got.Replies))
	}
	if ss.Epoch() != 1 {
		t.Fatalf("responder epoch %d, want 1", ss.Epoch())
	}
	if _, err := cs.Open(got.Replies[0]); err != nil {
		t.Fatal(err)
	}
	if cs.Epoch() != 1 || cs.RekeyPending() {
		t.Fatalf("initiator stuck: epoch=%d pending=%v", cs.Epoch(), cs.RekeyPending())
	}

	exchange(t, cs, ss, "after-recovery-c2s")
	exchange(t, ss, cs, "after-recovery-s2c")
}

// When the first ACCEPT did arrive, a late duplicate changes nothing.
func TestSession_DuplicateAcceptIgnored(t *testing.T) {
	cs, ss, _, _ := establish(t)

	propose, err := cs.ProposeEpoch()
	if err != nil {
		t.Fatal(err)
	}
	first, err := ss.Open(propose)
	if err != nil {
		t.Fatal(err)
	}
	again, err := cs.ResendProposal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Open(first.Replies[0]); err != nil {
		t.Fatal(err)
	}
	dup, err := ss.Open(again)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range dup.Replies {
		_, _ = cs.Open(r)
	}
	if cs.Epoch() != 1 || ss.Epoch() != 1 {
		t.Fatalf("epochs drifted: cs=%d ss=%d", cs.Epoch(), ss.Epoch())
	}
	exchange(t, cs, ss, "after-dup-c2s")
	exchange(t, ss, cs, "after-dup-s2c")
}

// ResendProposal has nothing to repeat without an outstanding proposal.
func TestSession_ResendWithoutProposal(t *testing.T) {
	cs, _, _, _ := establish(t)
	if _, err := cs.ResendProposal(); err != session.ErrNoProposal {
		t.Fatalf("expected ErrNoProposal, got %v", err)
	}
}
