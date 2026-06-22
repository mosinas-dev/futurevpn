package tun

import "errors"

// Errors shared by every platform implementation.
var (
	// ErrConfig means the requested device cannot be described.
	ErrConfig = errors.New("tun: invalid device configuration")
	// ErrTooLarge means a packet exceeds the device MTU.
	ErrTooLarge = errors.New("tun: packet exceeds device MTU")
	// ErrUnsupported means this platform has no TUN backend here.
	ErrUnsupported = errors.New("tun: unsupported platform")
)

// Config describes the device to open.
type Config struct {
	// Name requests a specific interface (e.g. "utun7", "gran0"). Empty
	// lets the platform pick the first free one.
	Name string
	// MTU sizes the device buffers and is reported by MTU(). Applying it
	// to the interface itself is the caller's business.
	MTU int
}

// Device is a platform TUN interface seen as a stream of bare inner IP
// packets: no link-layer header and no platform protocol prefix, one whole
// packet per Read and per Write.
//
// A Device tolerates one reader and one writer running concurrently, but
// not two of either. Close unblocks a pending Read.
type Device interface {
	// Read places the next inner packet into pkt, truncating it if pkt is
	// too small, and returns its length.
	Read(pkt []byte) (int, error)

	// Write injects one inner packet, returning how much of pkt was sent.
	Write(pkt []byte) (int, error)

	// Name is the interface name the OS assigned.
	Name() string

	// MTU is the configured maximum inner packet size.
	MTU() int

	// Close releases the device.
	Close() error
}

// Open creates a TUN device from cfg.
func Open(cfg Config) (Device, error) {
	if cfg.MTU <= 0 {
		return nil, ErrConfig
	}
	return openDevice(cfg)
}
