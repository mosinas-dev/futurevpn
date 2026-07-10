package session

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// Session-level errors.
var (
	// ErrReplay means a packet's counter was rejected by the replay window.
	ErrReplay = errors.New("session: replayed or stale packet")
	// ErrCounterExhausted means the send counter for the current epoch is
	// used up; the session must advance its epoch to continue.
	ErrCounterExhausted = errors.New("session: send counter exhausted")
	// ErrEpochInProgress means ProposeEpoch was called while a proposal is
	// already outstanding.
	ErrEpochInProgress = errors.New("session: epoch proposal already in progress")
	// ErrNoProposal means ResendProposal was called with nothing outstanding.
	ErrNoProposal = errors.New("session: no epoch proposal to resend")
)

// epochFramePayloadSize is X25519 pubkey || next-epoch uint32.
const epochFramePayloadSize = crypto.X25519KeySize + 4

// DataOverhead is what one DATA frame adds to the inner packet it carries.
const DataOverhead = wire.DataHeaderSize + wire.FrameHeaderSize + crypto.AEADTagSize

// sendState is the outbound half: chain key, epoch, and counter.
type sendState struct {
	chainKey [chainKeySize]byte
	epoch    uint32
	counter  uint32 // last counter used (pre-incremented)
}

// recvSlot is one inbound epoch: chain key, epoch, and its replay window.
type recvSlot struct {
	chainKey [chainKeySize]byte
	epoch    uint32
	replay   replayWindow
}

// pendingEpoch is an outstanding locally-initiated proposal awaiting ACCEPT.
type pendingEpoch struct {
	eph       crypto.X25519Keypair
	nextEpoch uint32
}

// Session is an established secure channel. Send and recv use independent
// chain keys, counters, and channel tags. A Session is not safe for
// concurrent use by multiple goroutines.
type Session struct {
	local ed25519.PublicKey // our identity, for the rekey tie-break
	peer  ed25519.PublicKey

	send sendState
	recv recvSlot  // current inbound epoch
	prev *recvSlot // previous inbound epoch, kept to drain in-flight packets

	pending *pendingEpoch
	accept  *sentAccept
}

// sentAccept is kept so a proposal resent after a lost ACCEPT gets the same answer.
type sentAccept struct {
	peerEph []byte
	packet  []byte
}

// NewClientSession builds the initiator's session: it sends on c2s and
// receives on s2c. local is our own long-term identity.
func NewClientSession(res *handshake.Result, local ed25519.PublicKey) *Session {
	return &Session{
		local: local,
		peer:  res.PeerStatic,
		send:  sendState{chainKey: res.ChainC2S},
		recv:  recvSlot{chainKey: res.ChainS2C},
	}
}

// NewServerSession builds the responder's session: it sends on s2c and
// receives on c2s.
func NewServerSession(res *handshake.Result, local ed25519.PublicKey) *Session {
	return &Session{
		local: local,
		peer:  res.PeerStatic,
		send:  sendState{chainKey: res.ChainS2C},
		recv:  recvSlot{chainKey: res.ChainC2S},
	}
}

// Peer returns the authenticated long-term identity of the remote peer.
func (s *Session) Peer() ed25519.PublicKey { return s.peer }

// Epoch returns the current send epoch (both directions advance together).
func (s *Session) Epoch() uint32 { return s.send.epoch }

// SendCounter returns how many packets this epoch has sent. Rotation policy
// lives in the loop that drives the tunnel, and this is what it counts.
func (s *Session) SendCounter() uint32 { return s.send.counter }

// RekeyPending reports whether a locally-initiated rotation is still waiting
// for its EPOCH_ACCEPT, so a trigger that fires again does not pile another
// proposal on top of it.
func (s *Session) RekeyPending() bool { return s.pending != nil }

// RecvTags returns the channel tags this session currently accepts inbound
// packets under: the current epoch, plus the previous epoch while its grace
// slot is retained. A server registry indexes sessions by these tags to
// demultiplex packets.
func (s *Session) RecvTags() []wire.ChannelTag {
	tags := []wire.ChannelTag{deriveChannelTag(s.recv.chainKey[:], s.recv.epoch)}
	if s.prev != nil {
		tags = append(tags, deriveChannelTag(s.prev.chainKey[:], s.prev.epoch))
	}
	return tags
}

// Received is the result of opening an inbound packet: data-frame payloads
// for the upper layer, plus any packets the session wants transmitted in
// response (EPOCH_ACCEPT, PONG).
type Received struct {
	Data    [][]byte
	Replies [][]byte
	// Closed is set when the peer ended the session with CLOSE.
	Closed bool
}

// Seal encodes frames into a new outbound data packet under the current
// epoch and returns the wire bytes, advancing the send counter.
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

// Open authenticates and decrypts an inbound packet (trying the current then
// the previous epoch slot), enforces replay protection, and dispatches its
// frames: DATA payloads are returned, control frames are handled internally,
// and any response packets are returned as replies.
func (s *Session) Open(packet []byte) (Received, error) {
	counter, pt, slot, err := s.openInSlot(packet)
	if err != nil {
		return Received{}, err
	}
	if !slot.replay.accept(uint64(counter)) {
		return Received{}, ErrReplay
	}
	frames, err := wire.ParseFrames(pt)
	if err != nil {
		return Received{}, err
	}

	var rcv Received
	for _, f := range frames {
		if err := s.dispatch(f, &rcv); err != nil {
			return rcv, err
		}
	}
	return rcv, nil
}

// openInSlot decrypts packet against the current epoch, falling back to the
// previous epoch slot (if any) for packets still in flight across a rotation.
func (s *Session) openInSlot(packet []byte) (uint32, []byte, *recvSlot, error) {
	counter, pt, err := openPacket(s.recv.chainKey[:], s.recv.epoch, packet)
	if err == nil {
		return counter, pt, &s.recv, nil
	}
	if errors.Is(err, ErrChannelTag) && s.prev != nil {
		counter, pt, err2 := openPacket(s.prev.chainKey[:], s.prev.epoch, packet)
		if err2 == nil {
			return counter, pt, s.prev, nil
		}
	}
	return 0, nil, nil, err
}

// dispatch routes one decrypted frame: data up, control handled in place.
func (s *Session) dispatch(f wire.Frame, rcv *Received) error {
	switch f.Type {
	case wire.FrameData:
		rcv.Data = append(rcv.Data, f.Payload)
	case wire.FramePadding, wire.FrameKeepalive, wire.FramePong:
		// nothing to do
	case wire.FramePing:
		pong, err := s.Seal([]wire.Frame{{Type: wire.FramePong, Payload: f.Payload}})
		if err != nil {
			return err
		}
		rcv.Replies = append(rcv.Replies, pong)
	case wire.FrameEpochPropose:
		reply, err := s.handlePropose(f.Payload)
		if err != nil {
			return err
		}
		if reply != nil {
			rcv.Replies = append(rcv.Replies, reply)
		}
	case wire.FrameEpochAccept:
		return s.handleAccept(f.Payload)
	case wire.FrameClose:
		rcv.Closed = true
	default:
		// Unknown frame types are ignored for forward compatibility.
	}
	return nil
}

// ProposeEpoch begins a key rotation: it generates a fresh ephemeral, records
// the pending proposal, and returns a packet carrying EPOCH_PROPOSE under the
// current epoch for the caller to send.
func (s *Session) ProposeEpoch() ([]byte, error) {
	if s.pending != nil {
		return nil, ErrEpochInProgress
	}
	eph, err := crypto.GenerateX25519()
	if err != nil {
		return nil, err
	}
	next := s.send.epoch + 1
	s.pending = &pendingEpoch{eph: eph, nextEpoch: next}
	return s.Seal([]wire.Frame{{Type: wire.FrameEpochPropose, Payload: epochPayload(eph.PublicKey(), next)}})
}

// ResendProposal seals the outstanding EPOCH_PROPOSE again with the same ephemeral.
func (s *Session) ResendProposal() ([]byte, error) {
	if s.pending == nil {
		return nil, ErrNoProposal
	}
	return s.Seal([]wire.Frame{{Type: wire.FrameEpochPropose, Payload: epochPayload(s.pending.eph.PublicKey(), s.pending.nextEpoch)}})
}

// handlePropose responds to a peer's EPOCH_PROPOSE. It returns the
// EPOCH_ACCEPT packet to send (sealed under the old epoch) before advancing,
// or nil when the proposal is stale or lost to the tie-break.
func (s *Session) handlePropose(payload []byte) ([]byte, error) {
	peerEph, next, ok := parseEpochPayload(payload)
	if ok && s.accept != nil && next == s.send.epoch && bytes.Equal(peerEph, s.accept.peerEph) {
		return s.accept.packet, nil
	}
	if !ok || next != s.send.epoch+1 {
		return nil, nil // malformed or stale: ignore
	}

	if s.pending != nil {
		// Simultaneous proposals: the lower fingerprint stays initiator.
		if s.weWinTieBreak() {
			return nil, nil // ignore peer's; await ACCEPT to our own
		}
		s.pending = nil // we lose: drop ours and accept theirs
	}

	eph, err := crypto.GenerateX25519()
	if err != nil {
		return nil, err
	}
	ds, err := eph.DH(peerEph)
	if err != nil {
		return nil, err
	}
	// Seal ACCEPT under the current (old) epoch so the peer, not yet
	// advanced, can read it; only then advance.
	reply, err := s.Seal([]wire.Frame{{Type: wire.FrameEpochAccept, Payload: epochPayload(eph.PublicKey(), next)}})
	if err != nil {
		return nil, err
	}
	s.advanceEpoch(ds)
	s.accept = &sentAccept{peerEph: bytes.Clone(peerEph), packet: reply}
	return reply, nil
}

// handleAccept completes a locally-initiated rotation upon EPOCH_ACCEPT.
func (s *Session) handleAccept(payload []byte) error {
	peerEph, next, ok := parseEpochPayload(payload)
	if !ok || s.pending == nil || next != s.pending.nextEpoch {
		return nil // unsolicited or stale: ignore
	}
	ds, err := s.pending.eph.DH(peerEph)
	if err != nil {
		return err
	}
	s.advanceEpoch(ds)
	s.pending = nil
	return nil
}

// advanceEpoch rotates both directions into the next epoch using the shared
// secret ds, retaining the old inbound slot to drain in-flight packets.
func (s *Session) advanceEpoch(ds []byte) {
	next := s.send.epoch + 1
	newSend := deriveNextChainKey(s.send.chainKey[:], ds, next)
	newRecv := deriveNextChainKey(s.recv.chainKey[:], ds, next)

	old := s.recv
	s.prev = &old
	s.recv = recvSlot{chainKey: newRecv, epoch: next}
	s.send = sendState{chainKey: newSend, epoch: next}
}

// weWinTieBreak reports whether our identity sorts below the peer's, making
// us the initiator under simultaneous proposals.
func (s *Session) weWinTieBreak() bool {
	return bytes.Compare(s.local, s.peer) < 0
}

func epochPayload(pub []byte, next uint32) []byte {
	out := make([]byte, 0, epochFramePayloadSize)
	out = append(out, pub...)
	return binary.BigEndian.AppendUint32(out, next)
}

func parseEpochPayload(payload []byte) (pub []byte, next uint32, ok bool) {
	if len(payload) != epochFramePayloadSize {
		return nil, 0, false
	}
	return payload[:crypto.X25519KeySize], binary.BigEndian.Uint32(payload[crypto.X25519KeySize:]), true
}
