package tun

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// linkCommands renders l as iproute2 invocations. The address family is
// carried by the prefixes themselves, so v4 and v6 spell the same.
func linkCommands(l Link) ([][]string, error) {
	if err := validateLink(l); err != nil {
		return nil, err
	}
	cmds := [][]string{
		{"ip", "link", "set", "dev", l.Name, "mtu", strconv.Itoa(l.MTU)},
		{"ip", "link", "set", "dev", l.Name, "up"},
		{"ip", "addr", "add", l.Address.String(), "dev", l.Name},
	}
	for _, r := range tunnelRoutes(l) {
		cmds = append(cmds, []string{"ip", "route", "add", r.String(), "dev", l.Name})
	}
	return cmds, nil
}

func nexthopQuery(a netip.Addr) command {
	return command{args: []string{"ip", "route", "get", a.String()}}
}

func parseNexthop(out string) (nexthop, error) {
	var hop nexthop
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			a, err := netip.ParseAddr(f[i+1])
			if err != nil {
				return nexthop{}, err
			}
			hop.gateway = a
		case "dev":
			if hop.iface == "" {
				hop.iface = f[i+1]
			}
		}
	}
	if hop.iface == "" {
		return nexthop{}, errors.New("no device in route output")
	}
	return hop, nil
}

func bypassDelete(a netip.Addr) []string {
	return []string{"ip", "route", "del", hostPrefix(a).String()}
}

func bypassStep(a netip.Addr, hop nexthop) step {
	add := []string{"ip", "route", "replace", hostPrefix(a).String()}
	if hop.gateway.IsValid() {
		add = append(add, "via", hop.gateway.String())
	}
	add = append(add, "dev", hop.iface)
	return step{do: command{args: add}, undo: command{args: bypassDelete(a)}}
}

func dnsStep(Link) (step, error) {
	return step{}, errors.New("tun: setting DNS is not supported on linux")
}

func verifyDNS(netip.Addr) error { return nil }
