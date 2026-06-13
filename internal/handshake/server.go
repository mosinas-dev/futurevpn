package handshake

import (
	"crypto/ed25519"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// Authorizer reports whether a client identity is allowed to connect.
type Authorizer func(clientPub ed25519.PublicKey) bool

// Server drives the responder side of the handshake.
type Server struct {
	id         crypto.SignKeypair
	authorized Authorizer
}

// NewServer creates a server with long-term identity id that admits only
// client identities accepted by authorized.
func NewServer(id crypto.SignKeypair, authorized Authorizer) *Server {
	return &Server{id: id, authorized: authorized}
}

// ServerPending holds the per-handshake state carried between RECV INIT and
// RECV CONFIRM. It is created only after a valid INIT.
type ServerPending struct {
	rk         []byte
	kHsClient  []byte
	tr         transcript // at T_resp
	authorized Authorizer
}

// RecvInit validates the client's INIT, performs the server half of the
// hybrid key agreement, signs the transcript, and returns the RESPOND
// message plus pending state to finish on CONFIRM. now bounds timestamp
// freshness.
func (s *Server) RecvInit(initBytes []byte, now time.Time) ([]byte, *ServerPending, error) {
	m, err := wire.DecodeInit(initBytes)
	if err != nil {
		return nil, nil, err
	}
	if !timestampFresh(Timestamp(m.Timestamp), now, maxClockSkew) {
		return nil, nil, errStaleInit
	}
	// PoW validation is deferred to the pow layer.

	esx, err := crypto.GenerateX25519()
	if err != nil {
		return nil, nil, err
	}
	ssDH, err := esx.DH(m.EphDH[:])
	if err != nil {
		return nil, nil, err
	}
	ssMLKEM, ct, err := crypto.MLKEMEncapsulate(m.EphMLKEM[:])
	if err != nil {
		return nil, nil, err
	}

	tr := newTranscript()
	tr.mix(initBytes) // -> T_init
	rk := deriveRoot(ssMLKEM, ssDH, tr.sum())
	kHsServer, kHsClient := deriveHandshakeKeys(rk)

	// Build the pre-signature prefix (header || ESX || ct), bind it, sign.
	prefix := wire.AppendHeader(nil, wire.MsgRespond)
	prefix = append(prefix, esx.PublicKey()...)
	prefix = append(prefix, ct...)
	tr.mix(prefix) // -> T_presig

	encSigID, err := sealAuth(kHsServer, s.id, tr.sum())
	if err != nil {
		return nil, nil, err
	}
	respondBytes := append(prefix, encSigID...)
	tr.mix(encSigID) // -> T_resp

	pending := &ServerPending{
		rk:         rk,
		kHsClient:  kHsClient,
		tr:         tr,
		authorized: s.authorized,
	}
	return respondBytes, pending, nil
}

// RecvConfirm validates the client's CONFIRM, authenticates and authorizes
// the client, and returns the established session keys.
func (p *ServerPending) RecvConfirm(confirmBytes []byte) (*Result, error) {
	m, err := wire.DecodeConfirm(confirmBytes)
	if err != nil {
		return nil, err
	}
	clientPub, err := openAuth(p.kHsClient, m.EncSigID[:], p.tr.sum())
	if err != nil {
		return nil, err
	}
	if !p.authorized(clientPub) {
		return nil, errUnauthorized
	}
	p.tr.mix(m.EncSigID[:]) // -> T_confirm

	c2s, s2c := deriveTrafficKeys(p.rk, p.tr.sum())
	res := &Result{PeerStatic: clientPub}
	copy(res.ChainC2S[:], c2s)
	copy(res.ChainS2C[:], s2c)
	return res, nil
}
