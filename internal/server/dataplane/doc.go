// Package dataplane is the server's userspace data path. Per-packet crypto
// lives in the session layer; what remains here is deciding where an inner
// IP packet goes — the routing table that binds inner address ranges to
// peer identities, and the check that keeps a peer inside its own range.
package dataplane
