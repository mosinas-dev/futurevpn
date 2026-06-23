//go:build !darwin && !linux

package tun

// linkCommands has no rendering for platforms without a backend.
func linkCommands(Link) ([][]string, error) { return nil, ErrUnsupported }
