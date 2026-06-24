package dataplane

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"slices"
)

// Errors from Table.Add.
var (
	// ErrRouteInvalid means the peer or the prefix is unusable.
	ErrRouteInvalid = errors.New("dataplane: invalid route")
	// ErrRouteConflict means another peer already claims that prefix.
	ErrRouteConflict = errors.New("dataplane: prefix already claimed")
)

// route binds one inner-network prefix to the peer that owns it.
type route struct {
	prefix netip.Prefix
	peer   ed25519.PublicKey
}

// Table is the tunnel's routing table: which inner addresses belong to
// which peer. It answers both directions of the question — where to send an
// inner packet, and whether a peer is allowed to claim a source address —
// so a peer's key is the only thing that grants it an address range.
//
// It is not safe for concurrent use; the loop that owns the data plane owns
// the table.
type Table struct {
	// Sorted by prefix length, longest first: the first match is the most
	// specific one.
	routes []route
}

// NewTable returns an empty routing table.
func NewTable() *Table { return &Table{} }

// Add binds prefix to peer. Re-adding a peer's own prefix is a no-op; a
// prefix already held by a different peer is a conflict.
func (t *Table) Add(peer ed25519.PublicKey, prefix netip.Prefix) error {
	if len(peer) != ed25519.PublicKeySize || !prefix.IsValid() {
		return ErrRouteInvalid
	}
	p := prefix.Masked()
	for _, r := range t.routes {
		if r.prefix != p {
			continue
		}
		if r.peer.Equal(peer) {
			return nil
		}
		return ErrRouteConflict
	}
	t.routes = append(t.routes, route{prefix: p, peer: peer})
	slices.SortStableFunc(t.routes, func(a, b route) int { return b.prefix.Bits() - a.prefix.Bits() })
	return nil
}

// Lookup resolves an inner destination address to its peer.
func (t *Table) Lookup(addr netip.Addr) (ed25519.PublicKey, bool) {
	for _, r := range t.routes {
		if r.prefix.Contains(addr) {
			return r.peer, true
		}
	}
	return nil, false
}

// Owns reports whether peer may use addr as an inner source address. A
// packet failing this check is a peer speaking for someone else.
func (t *Table) Owns(peer ed25519.PublicKey, addr netip.Addr) bool {
	for _, r := range t.routes {
		if r.prefix.Contains(addr) {
			return r.peer.Equal(peer)
		}
	}
	return false
}
