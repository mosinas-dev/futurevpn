package tun

import "strconv"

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
	for _, r := range extraRoutes(l) {
		cmds = append(cmds, []string{"ip", "route", "add", r.String(), "dev", l.Name})
	}
	return cmds, nil
}
