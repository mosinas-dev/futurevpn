package tun

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const routeGetGateway = `   route to: 203.0.113.10
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`

const routeGetInterface = `   route to: 1.1.1.1
destination: 1.1.1.1
  interface: utun4
      flags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1200         0
`

func TestParseNexthop_Gateway(t *testing.T) {
	got, err := parseNexthop(routeGetGateway)
	if err != nil {
		t.Fatal(err)
	}
	want := nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "en0"}
	if got != want {
		t.Fatalf("nexthop %+v, want %+v", got, want)
	}
}

func TestParseNexthop_OnLink(t *testing.T) {
	got, err := parseNexthop(routeGetInterface)
	if err != nil {
		t.Fatal(err)
	}
	if got.gateway.IsValid() || got.iface != "utun4" {
		t.Fatalf("nexthop %+v", got)
	}
}

func TestParseNexthop_Garbage(t *testing.T) {
	if _, err := parseNexthop("route: writing to routing socket: not in table\n"); err == nil {
		t.Fatal("no route parsed as a route")
	}
}

func TestBypassStep(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.10")
	s := bypassStep(server, nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "en0"})
	if want := []string{"route", "-q", "-n", "add", "-inet", "203.0.113.10/32", "192.168.1.1"}; !slices.Equal(s.do.args, want) {
		t.Fatalf("do %v, want %v", s.do.args, want)
	}
	if want := []string{"route", "-q", "-n", "delete", "-inet", "203.0.113.10/32"}; !slices.Equal(s.undo.args, want) {
		t.Fatalf("undo %v, want %v", s.undo.args, want)
	}

	onLink := bypassStep(server, nexthop{iface: "en0"})
	if want := []string{"route", "-q", "-n", "add", "-inet", "203.0.113.10/32", "-interface", "en0"}; !slices.Equal(onLink.do.args, want) {
		t.Fatalf("on-link do %v, want %v", onLink.do.args, want)
	}
}

func TestDNSStep(t *testing.T) {
	l := testLink()
	l.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")}
	s, err := dnsStep(l)
	if err != nil {
		t.Fatal(err)
	}
	if s.do.args[0] != "scutil" || s.undo.args[0] != "scutil" {
		t.Fatalf("dns not set through scutil: %v / %v", s.do.args, s.undo.args)
	}
	for _, want := range []string{
		"d.add ServerAddresses * 1.1.1.1 9.9.9.9",
		"set State:/Network/Service/futurevpn.gran/DNS",
		"d.add InterfaceName gran0",
		"d.add Addresses * 10.42.0.2",
		"d.add OverridePrimary # 1",
		"set State:/Network/Service/futurevpn.gran/IPv4",
	} {
		if !strings.Contains(s.do.stdin, want) {
			t.Errorf("dns script lacks %q:\n%s", want, s.do.stdin)
		}
	}
	if !strings.Contains(s.undo.stdin, "remove State:/Network/Service/futurevpn.gran/DNS") ||
		!strings.Contains(s.undo.stdin, "remove State:/Network/Service/futurevpn.gran/IPv4") {
		t.Errorf("undo does not remove the service:\n%s", s.undo.stdin)
	}
	if !s.do.quiet {
		t.Error("a refused scutil set would pass unnoticed")
	}
	if s.pre.stdin != s.undo.stdin {
		t.Error("a leftover service from a killed run is not cleared first")
	}
}

const scutilDNS = `DNS configuration

resolver #1
  nameserver[0] : 10.0.0.53
  if_index : 17 (utun4)
  flags    : Supplemental, Request A records
  order    : 103000

resolver #2
  domain   : corp.example
  nameserver[0] : 10.0.0.54
  order    : 150000

resolver #3
  nameserver[0] : 1.1.1.1
  nameserver[1] : 1.0.0.1
  if_index : 17 (utun4)
  flags    : Request A records
  order    : 200000

resolver #4
  domain   : local
  options  : mdns
  order    : 300000
`

func TestParseDefaultResolver(t *testing.T) {
	got, err := parseDefaultResolver(scutilDNS)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("default resolver %v, want 1.1.1.1", got)
	}
}

func TestParseDefaultResolver_None(t *testing.T) {
	if _, err := parseDefaultResolver("DNS configuration\n\nresolver #1\n  domain   : local\n"); err == nil {
		t.Fatal("domain resolver taken as the default")
	}
}
