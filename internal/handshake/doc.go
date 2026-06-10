// Package handshake implements the ГРАНЬ/1 three-message handshake as a
// pure state machine without I/O. INIT → RESPOND → CONFIRM, with optional
// CHALLENGE injected by an overloaded server.
package handshake
