package tun

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestTunnelRoutes_SplitsDefault(t *testing.T) {
	l := testLink()
	l.Routes = prefixes("0.0.0.0/0", "::/0")
	got := tunnelRoutes(l)
	want := prefixes("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1")
	if !slices.Equal(got, want) {
		t.Fatalf("routes %v, want %v", got, want)
	}
}

// Otherwise a dual-stack host sends all IPv6 around the tunnel.
func TestTunnelRoutes_FullV4CapturesV6(t *testing.T) {
	l := testLink()
	l.Routes = prefixes("0.0.0.0/0")
	got := tunnelRoutes(l)
	want := prefixes("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1")
	if !slices.Equal(got, want) {
		t.Fatalf("routes %v, want %v", got, want)
	}
}

func TestTunnelRoutes_SplitTunnelUnchanged(t *testing.T) {
	got := tunnelRoutes(testLink())
	if !slices.Equal(got, prefixes("10.99.0.0/16")) {
		t.Fatalf("routes %v", got)
	}
}

func TestNeedsBypass(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.10")
	if !needsBypass(server, prefixes("0.0.0.0/1", "128.0.0.0/1")) {
		t.Fatal("server inside the tunnel routes needs a bypass")
	}
	if needsBypass(server, prefixes("10.99.0.0/16")) {
		t.Fatal("split tunnel does not need a bypass")
	}
	if needsBypass(netip.Addr{}, prefixes("0.0.0.0/1")) {
		t.Fatal("no server, no bypass")
	}
}

type fakeRunner struct {
	ran  [][]string
	fail string
}

func (f *fakeRunner) run(c command) error {
	f.ran = append(f.ran, c.args)
	if len(c.args) > 0 && c.args[0] == f.fail {
		return errors.New("boom")
	}
	return nil
}

func cmd(args ...string) command { return command{args: args} }

func TestApply_RollsBackOnFailure(t *testing.T) {
	f := &fakeRunner{fail: "bad"}
	steps := []step{
		{do: cmd("a"), undo: cmd("undo-a")},
		{do: cmd("b")},
		{do: cmd("bad"), undo: cmd("undo-bad")},
	}
	if _, err := apply(steps, f.run); err == nil {
		t.Fatal("failure not reported")
	}
	want := [][]string{{"a"}, {"b"}, {"bad"}, {"undo-a"}}
	if !slices.EqualFunc(f.ran, want, slices.Equal) {
		t.Fatalf("ran %v, want %v", f.ran, want)
	}
}

func TestApply_UndoReverses(t *testing.T) {
	f := &fakeRunner{}
	steps := []step{
		{do: cmd("a"), undo: cmd("undo-a")},
		{do: cmd("b"), undo: cmd("undo-b")},
	}
	undo, err := apply(steps, f.run)
	if err != nil {
		t.Fatal(err)
	}
	f.ran = nil
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"undo-b"}, {"undo-a"}}
	if !slices.EqualFunc(f.ran, want, slices.Equal) {
		t.Fatalf("undo ran %v, want %v", f.ran, want)
	}
}

// DNS goes last, once the interface it names exists.
func TestPlan_Order(t *testing.T) {
	l := testLink()
	l.Routes = prefixes("0.0.0.0/0")
	l.Bypass = netip.MustParseAddr("203.0.113.10")
	l.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	lookup := func(netip.Addr) (nexthop, error) {
		return nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "en0"}, nil
	}
	steps, err := plan(l, lookup)
	if err != nil {
		t.Skipf("no backend here: %v", err)
	}
	if want := bypassStep(l.Bypass, nexthop{gateway: netip.MustParseAddr("192.168.1.1"), iface: "en0"}); !slices.Equal(steps[0].do.args, want.do.args) {
		t.Fatalf("first step %v, want the bypass", steps[0].do.args)
	}
	last, _ := dnsStep(l)
	if got := steps[len(steps)-1]; got.do.stdin != last.do.stdin {
		t.Fatalf("last step %v, want DNS", got.do.args)
	}
}

func TestPlan_RefusesBypassThroughTunnel(t *testing.T) {
	l := testLink()
	l.Routes = prefixes("0.0.0.0/0")
	l.Bypass = netip.MustParseAddr("203.0.113.10")
	lookup := func(netip.Addr) (nexthop, error) { return nexthop{iface: l.Name}, nil }
	if _, err := plan(l, lookup); err == nil {
		t.Fatal("bypass through the tunnel accepted")
	}
}

// scutil reports refusals on stdout and still exits 0.
func TestOutput_QuietCommandFailsOnOutput(t *testing.T) {
	if _, err := output(command{args: []string{"echo", "Permission denied"}, quiet: true}); err == nil {
		t.Fatal("output from a quiet command not treated as failure")
	}
	if _, err := output(command{args: []string{"true"}, quiet: true}); err != nil {
		t.Fatal(err)
	}
}
