package handshake

import (
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// respondPrefixSize is the part of RESPOND covered by the server signature:
// everything except the trailing enc_sig_id blob.
const respondPrefixSize = wire.RespondSize - wire.EncSigIDSize

// Client drives the initiator side of the handshake. It is single-use: one
// Init (optionally re-sent via Retry after a CHALLENGE) followed by one
// RecvRespond completes it.
type Client struct {
	id        crypto.SignKeypair
	serverPub ed25519.PublicKey

	ecx    crypto.X25519Keypair // ephemeral classical
	emk    crypto.MLKEMKeypair  // ephemeral post-quantum
	nonceC [wire.NonceSize]byte
	inited bool
	tr     transcript
}

// NewClient creates a client that authenticates the server against the
// expected long-term identity serverPub.
func NewClient(id crypto.SignKeypair, serverPub ed25519.PublicKey) *Client {
	return &Client{id: id, serverPub: serverPub}
}

// Init generates the ephemeral keys and produces the INIT message. now sets
// the handshake timestamp. The PoW solution field is zero; a server that
// demands work answers with CHALLENGE and the client re-sends via Retry.
func (c *Client) Init(now time.Time) ([]byte, error) {
	var err error
	if c.ecx, err = crypto.GenerateX25519(); err != nil {
		return nil, err
	}
	if c.emk, err = crypto.GenerateMLKEM(); err != nil {
		return nil, err
	}
	if _, err = rand.Read(c.nonceC[:]); err != nil {
		return nil, err
	}
	c.inited = true
	return c.emitInit([wire.PowSolSize]byte{}, now), nil
}

// NonceC returns the client nonce carried in INIT. PoW solutions are mined
// against it, so a solved challenge covers exactly this handshake.
func (c *Client) NonceC() [wire.NonceSize]byte { return c.nonceC }

// Retry re-sends INIT with the mined PoW solution after a CHALLENGE. The
// nonce and ephemerals are reused — the first INIT consumed no key material
// on either side — but the timestamp is refreshed and the transcript
// restarts from the retried bytes, since the server never saw the original.
func (c *Client) Retry(sol [wire.PowSolSize]byte, now time.Time) ([]byte, error) {
	if !c.inited {
		return nil, ErrRetryBeforeInit
	}
	return c.emitInit(sol, now), nil
}

// emitInit encodes INIT from the stored handshake state and rebases the
// transcript on it.
func (c *Client) emitInit(sol [wire.PowSolSize]byte, now time.Time) []byte {
	m := wire.Init{NonceC: c.nonceC, PowSol: sol}
	copy(m.EphDH[:], c.ecx.PublicKey())
	copy(m.EphMLKEM[:], c.emk.EncapsulationKey())
	m.Timestamp = [wire.TimestampSize]byte(encodeTimestamp(now))

	initBytes := m.Encode(nil)
	c.tr = newTranscript()
	c.tr.mix(initBytes) // -> T_init
	return initBytes
}

// RecvRespond processes the server's RESPOND: it completes the hybrid key
// agreement, authenticates the server, and returns the CONFIRM message to
// send plus the established session keys.
func (c *Client) RecvRespond(respondBytes []byte) ([]byte, *Result, error) {
	m, err := wire.DecodeRespond(respondBytes)
	if err != nil {
		return nil, nil, err
	}

	ssDH, err := c.ecx.DH(m.EphDH[:])
	if err != nil {
		return nil, nil, err
	}
	ssMLKEM, err := c.emk.Decapsulate(m.CtMLKEM[:])
	if err != nil {
		return nil, nil, err
	}

	// RK binds both shared secrets to the post-INIT transcript.
	rk := deriveRoot(ssMLKEM, ssDH, c.tr.sum())
	kHsServer, kHsClient := deriveHandshakeKeys(rk)

	// Authenticate the server over T_presig (transcript through the
	// pre-signature part of RESPOND).
	c.tr.mix(respondBytes[:respondPrefixSize]) // -> T_presig
	serverPub, err := openAuth(kHsServer, m.EncSigID[:], c.tr.sum())
	if err != nil {
		return nil, nil, err
	}
	if !serverPub.Equal(c.serverPub) {
		return nil, nil, ErrServerIdentity
	}
	c.tr.mix(m.EncSigID[:]) // -> T_resp

	// Authenticate ourselves over T_resp and build CONFIRM.
	confirmBlob, err := sealAuth(kHsClient, c.id, c.tr.sum())
	if err != nil {
		return nil, nil, err
	}
	var cm wire.Confirm
	copy(cm.EncSigID[:], confirmBlob)
	confirmBytes := cm.Encode(nil)
	c.tr.mix(confirmBlob) // -> T_confirm

	c2s, s2c := deriveTrafficKeys(rk, c.tr.sum())
	res := &Result{PeerStatic: serverPub}
	copy(res.ChainC2S[:], c2s)
	copy(res.ChainS2C[:], s2c)
	return confirmBytes, res, nil
}
