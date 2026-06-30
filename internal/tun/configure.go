package tun

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Link is the addressing to apply to an open device. Assigning addresses
// and routes is the one part of the tunnel that has no portable API, so it
// goes through the platform's own tooling.
type Link struct {
	Name    string         // interface name, as reported by Device.Name
	Address netip.Prefix   // local tunnel address with its subnet
	MTU     int            // maximum inner packet size
	Routes  []netip.Prefix // subnets steered into the tunnel
}

// Configure brings the interface up with l's addressing. It is idempotent
// only to the extent the platform tools are: re-adding an existing route is
// an error, as it should be — it means two tunnels are fighting over it.
func Configure(l Link) error {
	cmds, err := linkCommands(l)
	if err != nil {
		return err
	}
	for _, c := range cmds {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("tun: %s: %w: %s", strings.Join(c, " "), err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// extraRoutes drops the routes the address already provides: assigning
// 10.42.0.2/24 makes the kernel install 10.42.0.0/24 by itself, and asking
// for it a second time fails the whole interface.
func extraRoutes(l Link) []netip.Prefix {
	connected := l.Address.Masked()
	out := make([]netip.Prefix, 0, len(l.Routes))
	for _, r := range l.Routes {
		if r.Masked() == connected {
			continue
		}
		out = append(out, r)
	}
	return out
}

// validateLink rejects a link description before any command runs, so a
// half-configured interface is never left behind.
func validateLink(l Link) error {
	if l.Name == "" || !l.Address.IsValid() || l.MTU <= 0 {
		return ErrConfig
	}
	for _, r := range l.Routes {
		if !r.IsValid() {
			return ErrConfig
		}
	}
	return nil
}
