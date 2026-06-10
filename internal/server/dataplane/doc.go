// Package dataplane defines the DataPlane interface that owns per-packet
// processing: AEAD, replay-window check, frame demux. The MVP ships a
// pure-Go userspace implementation; a future eBPF/XDP implementation
// can replace it without touching the control plane.
package dataplane
