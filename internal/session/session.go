package session

import (
	"crypto/ed25519"
	"errors"
	"math"

	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// Session-level errors.
var (
	// ErrReplay means a packet's counter was rejected by the replay window
	// (duplicate or too old).
	ErrReplay = errors.New("session: replayed or stale packet")
	// ErrCounterExhausted means the send counter for the current epoch is
	// used up; the session must advance its epoch to continue.
	ErrCounterExhausted = errors.New("session: send counter exhausted")
)

// direction holds the per-direction state of one half of a session.
type direction struct {
	chainKey [chainKeySize]byte
	epoch    uint32
	counter  uint32       // send: last counter used (pre-incremented)
	replay   replayWindow // recv only
}

// Session is an established secure channel. Send and recv use independent
// chain keys, counters, and channel tags. A Session is not safe for
// concurrent use by multiple goroutines.
type Session struct {
	peer ed25519.PublicKey
	send direction
	recv direction
}

// NewClientSession builds the initiator's session: it sends on c2s and
// receives on s2c.
func NewClientSession(res *handshake.Result) *Session {
	return &Session{
		peer: res.PeerStatic,
		send: direction{chainKey: res.ChainC2S},
		recv: direction{chainKey: res.ChainS2C},
	}
}

// NewServerSession builds the responder's session: it sends on s2c and
// receives on c2s.
func NewServerSession(res *handshake.Result) *Session {
	return &Session{
		peer: res.PeerStatic,
		send: direction{chainKey: res.ChainS2C},
		recv: direction{chainKey: res.ChainC2S},
	}
}

// Peer returns the authenticated long-term identity of the remote peer.
func (s *Session) Peer() ed25519.PublicKey { return s.peer }

// Seal encodes frames into the plaintext of a new outbound data packet and
// returns the wire bytes. It advances the send counter; a fresh per-packet
// key follows from it.
func (s *Session) Seal(frames []wire.Frame) ([]byte, error) {
	if s.send.counter == math.MaxUint32 {
		return nil, ErrCounterExhausted
	}
	s.send.counter++

	var pt []byte
	for _, f := range frames {
		var err error
		if pt, err = wire.AppendFrame(pt, f); err != nil {
			return nil, err
		}
	}
	return sealPacket(s.send.chainKey[:], s.send.epoch, s.send.counter, pt)
}

// Open authenticates and decrypts an inbound data packet, enforces replay
// protection, and returns the frames it carried.
func (s *Session) Open(packet []byte) ([]wire.Frame, error) {
	counter, pt, err := openPacket(s.recv.chainKey[:], s.recv.epoch, packet)
	if err != nil {
		return nil, err
	}
	if !s.recv.replay.accept(uint64(counter)) {
		return nil, ErrReplay
	}
	return wire.ParseFrames(pt)
}
