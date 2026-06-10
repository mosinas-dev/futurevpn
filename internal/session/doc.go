// Package session holds per-peer post-handshake state: chain keys, send
// and receive counters, replay window, channel tag, current epoch, and
// last-seen peer address. The Session struct is laid out so it can later
// be mirrored into an eBPF map without restructuring.
package session
