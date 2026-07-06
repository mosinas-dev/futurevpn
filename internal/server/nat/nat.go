// Package nat lets tunnel clients reach the internet through a Linux server.
package nat

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
)

const table = "gran"

var ErrUnsupported = errors.New("nat: supported on linux only")

type Config struct {
	Sources []netip.Prefix // tunnel subnet and every peer's addresses
	Egress  string         // outbound interface; empty takes the default route's
}

func Enable(c Config) (undo func() error, err error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupported
	}
	var undos []func() error
	undoAll := func() error {
		var errs []error
		for i := len(undos) - 1; i >= 0; i-- {
			errs = append(errs, undos[i]())
		}
		return errors.Join(errs...)
	}
	for fam, sources := range byFamily(c.Sources) {
		u, err := enableFamily(fam, sources, c.Egress)
		if err != nil {
			_ = undoAll()
			return nil, err
		}
		undos = append(undos, u)
	}
	return undoAll, nil
}

func enableFamily(fam string, sources []netip.Prefix, egress string) (func() error, error) {
	if egress == "" {
		out, err := output(defaultRouteQuery(fam), "")
		if err != nil {
			return nil, err
		}
		if egress, err = parseDefaultDev(out); err != nil {
			return nil, err
		}
	}
	restoreForwarding, err := setForwarding(forwardingPath(fam))
	if err != nil {
		return nil, err
	}
	if _, err := output([]string{"nft", "-f", "-"}, ruleset(fam, sources, egress)); err != nil {
		_ = restoreForwarding()
		return nil, err
	}
	return func() error {
		_, err := output([]string{"nft", "delete", "table", fam, table}, "")
		return errors.Join(err, restoreForwarding())
	}, nil
}

func byFamily(sources []netip.Prefix) map[string][]netip.Prefix {
	sorted := slices.Clone(sources)
	slices.SortStableFunc(sorted, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	out := make(map[string][]netip.Prefix)
	for _, p := range sorted {
		p = p.Masked()
		fam := "ip6"
		if p.Addr().Is4() {
			fam = "ip"
		}
		if slices.ContainsFunc(out[fam], func(q netip.Prefix) bool { return q.Contains(p.Addr()) }) {
			continue
		}
		out[fam] = append(out[fam], p)
	}
	for fam := range out {
		slices.SortFunc(out[fam], func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	}
	return out
}

// Declaring the table first makes the delete safe when it does not exist yet.
func ruleset(fam string, sources []netip.Prefix, egress string) string {
	set := make([]string, len(sources))
	for i, p := range sources {
		set[i] = p.String()
	}
	return fmt.Sprintf(`table %[1]s %[2]s
delete table %[1]s %[2]s
table %[1]s %[2]s {
	chain postrouting {
		type nat hook postrouting priority 100; policy accept;
		%[1]s saddr { %[3]s } oifname %[4]q masquerade
	}
}
`, fam, table, strings.Join(set, ", "), egress)
}

func defaultRouteQuery(fam string) []string {
	if fam == "ip" {
		return []string{"ip", "-4", "-o", "route", "show", "default"}
	}
	return []string{"ip", "-6", "-o", "route", "show", "default"}
}

func parseDefaultDev(out string) (string, error) {
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1], nil
		}
	}
	return "", errors.New("nat: no default route to masquerade behind; set nat.egress")
}

func forwardingPath(fam string) string {
	if fam == "ip" {
		return "/proc/sys/net/ipv4/ip_forward"
	}
	return "/proc/sys/net/ipv6/conf/all/forwarding"
}

func setForwarding(path string) (func() error, error) {
	before, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("nat: %w", err)
	}
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		return nil, fmt.Errorf("nat: enable forwarding: %w", err)
	}
	return func() error {
		// Left on if it was on: something else on the host may rely on it.
		if bytes.Equal(bytes.TrimSpace(before), []byte("1")) {
			return nil
		}
		return os.WriteFile(path, before, 0o644)
	}, nil
}

func output(args []string, stdin string) (string, error) {
	cmd := exec.Command(args[0], args[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nat: %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}
