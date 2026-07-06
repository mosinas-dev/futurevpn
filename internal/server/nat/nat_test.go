package nat

import (
	"net/netip"
	"testing"
)

// One transaction replaces a leftover table instead of doubling it.
func TestRuleset_V4(t *testing.T) {
	got := ruleset("ip", []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24"), netip.MustParsePrefix("10.42.1.0/24")}, "eth0")
	want := `table ip gran
delete table ip gran
table ip gran {
	chain postrouting {
		type nat hook postrouting priority 100; policy accept;
		ip saddr { 10.42.0.0/24, 10.42.1.0/24 } oifname "eth0" masquerade
	}
}
`
	if got != want {
		t.Fatalf("ruleset:\n%s\nwant:\n%s", got, want)
	}
}

func TestRuleset_V6(t *testing.T) {
	got := ruleset("ip6", []netip.Prefix{netip.MustParsePrefix("fd42::/64")}, "eth0")
	want := `table ip6 gran
delete table ip6 gran
table ip6 gran {
	chain postrouting {
		type nat hook postrouting priority 100; policy accept;
		ip6 saddr { fd42::/64 } oifname "eth0" masquerade
	}
}
`
	if got != want {
		t.Fatalf("ruleset:\n%s\nwant:\n%s", got, want)
	}
}

func TestParseDefaultDev(t *testing.T) {
	out := "default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.5 metric 100 \ndefault via 10.0.1.1 dev eth1 metric 200 \n"
	got, err := parseDefaultDev(out)
	if err != nil {
		t.Fatal(err)
	}
	if got != "eth0" {
		t.Fatalf("egress %q, want eth0", got)
	}
}

func TestParseDefaultDev_None(t *testing.T) {
	if _, err := parseDefaultDev(""); err == nil {
		t.Fatal("no default route parsed as an egress")
	}
}

func TestForwardingPath(t *testing.T) {
	if p := forwardingPath("ip"); p != "/proc/sys/net/ipv4/ip_forward" {
		t.Fatalf("v4 path %q", p)
	}
	if p := forwardingPath("ip6"); p != "/proc/sys/net/ipv6/conf/all/forwarding" {
		t.Fatalf("v6 path %q", p)
	}
}

func TestSetForwarding_Restores(t *testing.T) {
	for _, before := range []string{"0\n", "1\n"} {
		path := t.TempDir() + "/ip_forward"
		writeFile(t, path, before)
		undo, err := setForwarding(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path); got != "1\n" {
			t.Fatalf("forwarding %q after enable", got)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path); got != before {
			t.Fatalf("forwarding %q after undo, want %q", got, before)
		}
	}
}

func TestByFamily(t *testing.T) {
	got := byFamily([]netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/24"),
		netip.MustParsePrefix("fd42::/64"),
		netip.MustParsePrefix("10.42.1.7/32"),
		netip.MustParsePrefix("10.42.0.5/32"),
	})
	if len(got) != 2 {
		t.Fatalf("families %v", got)
	}
	v4 := got["ip"]
	if len(v4) != 2 || v4[0].String() != "10.42.0.0/24" || v4[1].String() != "10.42.1.7/32" {
		t.Fatalf("v4 %v: covered prefixes are dropped, others kept", v4)
	}
	if v6 := got["ip6"]; len(v6) != 1 || v6[0].String() != "fd42::/64" {
		t.Fatalf("v6 %v", v6)
	}
}
