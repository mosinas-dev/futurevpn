package tun

import (
	"bytes"
	"errors"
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
	Bypass  netip.Addr     // server, kept on its old path so the tunnel does not carry itself
	DNS     []netip.Addr
}

type command struct {
	args  []string
	stdin string
	quiet bool // any output means failure
}

func (c command) empty() bool { return len(c.args) == 0 }

// pre clears what a killed run left and may fail; undo is empty when the
// change dies with the interface.
type step struct {
	pre, do, undo command
}

type nexthop struct {
	gateway netip.Addr // zero when the destination is on-link
	iface   string
}

// Configure returns how to revert what outlives the interface: the bypass and DNS.
func Configure(l Link) (undo func() error, err error) {
	if err := validateLink(l); err != nil {
		return nil, err
	}
	steps, err := plan(l, lookupNexthop)
	if err != nil {
		return nil, err
	}
	undo, err = apply(steps, run)
	if err != nil {
		return nil, err
	}
	if len(l.DNS) > 0 {
		if err := verifyDNS(l.DNS[0]); err != nil {
			_ = undo()
			return nil, err
		}
	}
	return undo, nil
}

// The bypass goes first, while the lookup still sees the path outside the tunnel.
func plan(l Link, lookup func(netip.Addr) (nexthop, error)) ([]step, error) {
	var steps []step
	if needsBypass(l.Bypass, tunnelRoutes(l)) {
		hop, err := lookup(l.Bypass)
		if err != nil {
			return nil, fmt.Errorf("tun: route to %s: %w", l.Bypass, err)
		}
		if hop.iface == l.Name {
			return nil, fmt.Errorf("tun: route to %s already goes through %s", l.Bypass, l.Name)
		}
		steps = append(steps, bypassStep(l.Bypass, hop))
	}
	cmds, err := linkCommands(l)
	if err != nil {
		return nil, err
	}
	for _, c := range cmds {
		steps = append(steps, step{do: command{args: c}})
	}
	if len(l.DNS) > 0 {
		s, err := dnsStep(l)
		if err != nil {
			return nil, err
		}
		steps = append(steps, s)
	}
	return steps, nil
}

func lookupNexthop(a netip.Addr) (nexthop, error) {
	// A bypass left by a killed run would answer the lookup.
	_ = run(command{args: bypassDelete(a)})
	out, err := output(nexthopQuery(a))
	if err != nil {
		return nexthop{}, err
	}
	return parseNexthop(out)
}

func apply(steps []step, run func(command) error) (func() error, error) {
	var done []step
	undo := func() error {
		var errs []error
		for i := len(done) - 1; i >= 0; i-- {
			if u := done[i].undo; !u.empty() {
				errs = append(errs, run(u))
			}
		}
		return errors.Join(errs...)
	}
	for _, s := range steps {
		if !s.pre.empty() {
			_ = run(s.pre)
		}
		if err := run(s.do); err != nil {
			_ = undo()
			return nil, err
		}
		done = append(done, s)
	}
	return undo, nil
}

func run(c command) error {
	_, err := output(c)
	return err
}

func output(c command) (string, error) {
	cmd := exec.Command(c.args[0], c.args[1:]...)
	if c.stdin != "" {
		cmd.Stdin = strings.NewReader(c.stdin)
	}
	out, err := cmd.CombinedOutput()
	if err == nil && c.quiet && len(bytes.TrimSpace(out)) > 0 {
		err = errors.New("unexpected output")
	}
	if err != nil {
		return "", fmt.Errorf("tun: %s: %w: %s", strings.Join(c.args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

var (
	v4Halves = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	v6Halves = []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

// tunnelRoutes drops the routes the address already provides: assigning
// 10.42.0.2/24 makes the kernel install 10.42.0.0/24 by itself, and asking
// for it a second time fails the whole interface.
func tunnelRoutes(l Link) []netip.Prefix {
	connected := l.Address.Masked()
	var out []netip.Prefix
	full4, full6 := false, false
	for _, r := range l.Routes {
		switch {
		case r.Masked() == connected:
		case r.Bits() == 0 && r.Addr().Is4():
			full4 = true
		case r.Bits() == 0:
			full6 = true
		default:
			out = append(out, r)
		}
	}
	// Two halves win over the original default without replacing it.
	if full4 {
		out = append(out, v4Halves...)
	}
	// IPv6 left outside a full tunnel would leak on a dual-stack host.
	if full4 || full6 {
		out = append(out, v6Halves...)
	}
	return out
}

func needsBypass(server netip.Addr, routes []netip.Prefix) bool {
	if !server.IsValid() {
		return false
	}
	for _, r := range routes {
		if r.Contains(server) {
			return true
		}
	}
	return false
}

func hostPrefix(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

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
	for _, a := range l.DNS {
		if !a.IsValid() {
			return ErrConfig
		}
	}
	return nil
}
