//go:build !darwin && !linux

package tun

// openDevice is the fallback for platforms without a backend yet.
func openDevice(Config) (Device, error) { return nil, ErrUnsupported }
