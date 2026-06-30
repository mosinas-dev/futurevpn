package tun

import "strconv"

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
	for _, r := range extraRoutes(l) {
		family := "-inet"
		if !r.Addr().Is4() {
			family = "-inet6"
		}
		cmds = append(cmds, []string{"route", "-q", "-n", "add", family, r.String(), "-interface", l.Name})
	}
	return cmds, nil
}
