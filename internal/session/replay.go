package session

// replayWindowSize is the number of recent counters tracked. It tolerates
// reordering up to this depth without false rejects.
const replayWindowSize = 4096

const (
	blockBits = 64
	// One redundant block beyond the effective window: a window of
	// replayWindowSize bits can straddle replayWindowSize/64 + 1 distinct
	// blocks, so the bitmap needs that many physical slots to avoid
	// aliasing two in-window blocks onto one (RFC 6479 / WireGuard).
	replayBlocks = replayWindowSize/blockBits + 1 // 65
)

// replayWindow is a sliding-window anti-replay filter in the style of
// RFC 6479: it tracks the highest counter accepted plus a bitmap of the
// window below it. Counter 0 is reserved and never accepted.
type replayWindow struct {
	last   uint64
	bitmap [replayBlocks]uint64
}

// accept reports whether seq is fresh — not zero, not already seen, and not
// older than the window — and records it when so.
func (w *replayWindow) accept(seq uint64) bool {
	if seq == 0 {
		return false
	}

	if seq > w.last {
		// Advance: clear the blocks now entering the window so stale bits
		// from a previous pass cannot masquerade as duplicates.
		cur := w.last / blockBits
		next := seq / blockBits
		if next-cur >= replayBlocks {
			for i := range w.bitmap {
				w.bitmap[i] = 0
			}
		} else {
			for i := cur + 1; i <= next; i++ {
				w.bitmap[i%replayBlocks] = 0
			}
		}
		w.last = seq
	} else if seq+replayWindowSize <= w.last {
		return false // too old
	}

	idx := (seq / blockBits) % replayBlocks
	mask := uint64(1) << (seq % blockBits)
	if w.bitmap[idx]&mask != 0 {
		return false // duplicate
	}
	w.bitmap[idx] |= mask
	return true
}
