package session

import (
	"math/rand"
	"testing"
)

func TestReplay_FirstAccepted(t *testing.T) {
	var w replayWindow
	if !w.accept(1) {
		t.Fatal("first packet rejected")
	}
}

func TestReplay_ZeroRejected(t *testing.T) {
	var w replayWindow
	if w.accept(0) {
		t.Fatal("counter 0 accepted (reserved/invalid)")
	}
}

func TestReplay_DuplicateRejected(t *testing.T) {
	var w replayWindow
	if !w.accept(5) {
		t.Fatal("5 should be accepted")
	}
	if w.accept(5) {
		t.Fatal("duplicate 5 accepted")
	}
}

func TestReplay_InOrderAccepted(t *testing.T) {
	var w replayWindow
	for n := uint64(1); n <= 10000; n++ {
		if !w.accept(n) {
			t.Fatalf("in-order packet %d rejected", n)
		}
	}
}

func TestReplay_ReorderWithinWindow(t *testing.T) {
	var w replayWindow
	if !w.accept(100) {
		t.Fatal("100 rejected")
	}
	// Older but inside the window: accepted once.
	for _, n := range []uint64{99, 50, 1} {
		if !w.accept(n) {
			t.Errorf("in-window %d rejected", n)
		}
		if w.accept(n) {
			t.Errorf("duplicate %d accepted", n)
		}
	}
}

func TestReplay_TooOldRejected(t *testing.T) {
	var w replayWindow
	if !w.accept(replayWindowSize + 100) {
		t.Fatal("advance rejected")
	}
	// Exactly windowSize below the max is out of the window.
	if w.accept(100) {
		t.Fatal("too-old packet accepted")
	}
}

func TestReplay_LargeJumpClearsWindow(t *testing.T) {
	var w replayWindow
	if !w.accept(1) {
		t.Fatal("1 rejected")
	}
	// Jump far beyond the window; old bits must be cleared so a counter at
	// the new position is accepted, not seen as a stale duplicate.
	big := uint64(10 * replayWindowSize)
	if !w.accept(big) {
		t.Fatal("big jump rejected")
	}
	if !w.accept(big - 1) {
		t.Fatal("neighbour after big jump rejected")
	}
}

// Differential fuzz: the window's decisions must match a set-based oracle
// that accepts seq>0, never-seen, and not older than the window behind the
// running maximum.
func FuzzReplay_MatchesOracle(f *testing.F) {
	f.Add(int64(1), uint(200))
	f.Add(int64(42), uint(5000))
	f.Fuzz(func(t *testing.T, seed int64, n uint) {
		if n > 20000 {
			n = 20000
		}
		rng := rand.New(rand.NewSource(seed))
		var w replayWindow
		seen := map[uint64]bool{}
		var max uint64

		for range int(n) {
			// Bias toward values near the current max to exercise the window.
			var seq uint64
			switch rng.Intn(4) {
			case 0:
				seq = uint64(rng.Intn(replayWindowSize * 3))
			default:
				lo := uint64(0)
				if max > replayWindowSize {
					lo = max - replayWindowSize
				}
				seq = lo + uint64(rng.Intn(int(max-lo)+replayWindowSize/2+1))
			}

			want := seq != 0 && !seen[seq] && !(max >= replayWindowSize && seq+replayWindowSize <= max)
			got := w.accept(seq)
			if got != want {
				t.Fatalf("seq=%d max=%d: got %v want %v", seq, max, got, want)
			}
			if got {
				seen[seq] = true
				if seq > max {
					max = seq
				}
			}
		}
	})
}
