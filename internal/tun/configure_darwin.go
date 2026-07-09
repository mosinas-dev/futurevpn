package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// A fixed name lets a new run clear what a killed one left.
const dnsService = "State:/Network/Service/futurevpn.gran"

// linkCommands renders l as ifconfig(8) and route(8) invocations. A utun is
// a point-to-point interface, so macOS insists on a destination address;
// pointing it back at ourselves keeps the peer reachable through the
// explicit routes rather than through interface addressing.
func linkCommands(l Link) ([][]string, error) {
	if err := validateLink(l); err != nil {
		return nil, err
	}
	var cmds [][]string
	if l.Address.Addr().Is4() {
		cmds = append(cmds, []string{"ifconfig", l.Name, "inet", l.Address.String(), l.Address.Addr().String(), "alias"})
	} else {
		cmds = append(cmds, []string{"ifconfig", l.Name, "inet6", l.Address.String(), "alias"})
	}
	cmds = append(cmds,
		[]string{"ifconfig", l.Name, "mtu", strconv.Itoa(l.MTU)},
		[]string{"ifconfig", l.Name, "up"},
	)
	// Pointed at itself, the address installs only a host route, unlike on Linux.
	if a := l.Address; a.Addr().Is4() && a.Bits() < 32 {
		cmds = append(cmds, []string{"route", "-q", "-n", "add", "-inet", a.Masked().String(), "-interface", l.Name})
	}
	for _, r := range tunnelRoutes(l) {
		cmds = append(cmds, []string{"route", "-q", "-n", "add", family(r.Addr()), r.String(), "-interface", l.Name})
	}
	return cmds, nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "-inet"
	}
	return "-inet6"
}

func nexthopQuery(a netip.Addr) command {
	return command{args: []string{"route", "-n", "get", family(a), a.String()}}
}

// An on-link destination has no gateway line, or a link# one.
func parseNexthop(out string) (nexthop, error) {
	var hop nexthop
	for line := range strings.Lines(out) {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "gateway":
			if a, err := netip.ParseAddr(val); err == nil {
				hop.gateway = a
			}
		case "interface":
			hop.iface = val
		}
	}
	if hop.iface == "" {
		return nexthop{}, errors.New("no interface in route output")
	}
	return hop, nil
}

func bypassDelete(a netip.Addr) []string {
	return []string{"route", "-q", "-n", "delete", family(a), hostPrefix(a).String()}
}

func bypassStep(a netip.Addr, hop nexthop) step {
	add := []string{"route", "-q", "-n", "add", family(a), hostPrefix(a).String()}
	if hop.gateway.IsValid() {
		add = append(add, hop.gateway.String())
	} else {
		add = append(add, "-interface", hop.iface)
	}
	return step{do: command{args: add}, undo: command{args: bypassDelete(a)}}
}

// Our own service claiming primary leaves the user's settings alone and dies with a reboot.
func dnsStep(l Link) (step, error) {
	proto := "IPv4"
	if !l.Address.Addr().Is4() {
		proto = "IPv6"
	}
	servers := make([]string, len(l.DNS))
	for i, a := range l.DNS {
		servers[i] = a.String()
	}
	set := fmt.Sprintf(`d.init
d.add ServerAddresses * %s
set %s/DNS
d.init
d.add InterfaceName %s
d.add Addresses * %s
d.add OverridePrimary # 1
set %s/%s
`, strings.Join(servers, " "), dnsService, l.Name, l.Address.Addr(), dnsService, proto)
	remove := fmt.Sprintf("remove %s/%s\nremove %s/DNS\n", dnsService, proto, dnsService)
	scutil := []string{"scutil"}
	return step{
		pre:  command{args: scutil, stdin: remove},
		do:   command{args: scutil, stdin: set, quiet: true},
		undo: command{args: scutil, stdin: remove},
	}, nil
}

// scutil exits 0 even when configd ignores the service, so read it back.
func verifyDNS(want netip.Addr) error {
	var got netip.Addr
	for range 20 {
		out, err := output(command{args: []string{"scutil", "--dns"}})
		if err != nil {
			return err
		}
		if got, err = parseDefaultResolver(out); err == nil && got == want {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("tun: system resolver is %v, not %v: the DNS override did not take", got, want)
}

// The default resolver is the first one neither scoped to a domain nor supplemental.
func parseDefaultResolver(out string) (netip.Addr, error) {
	for _, block := range strings.Split(out, "\nresolver #")[1:] {
		var first netip.Addr
		scoped := false
		for line := range strings.Lines(block) {
			key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			key, val = strings.TrimSpace(key), strings.TrimSpace(val)
			switch {
			case key == "domain":
				scoped = true
			case key == "flags" && strings.Contains(val, "Supplemental"):
				scoped = true
			case key == "nameserver[0]":
				first, _ = netip.ParseAddr(val)
			}
		}
		if !scoped && first.IsValid() {
			return first, nil
		}
	}
	return netip.Addr{}, errors.New("no default resolver")
}
