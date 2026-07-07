package dataplane_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
)

func waitStat(t *testing.T, name string, get func() uint64, want uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for get() < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d, want at least %d", name, get(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNode_CountsTraffic(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)
	st := h.node.Stats()

	if got := st.Peers.Load(); got != 1 {
		t.Fatalf("peers = %d, want 1", got)
	}
	if _, err := h.kernel.Write(ipPacket(t, "10.42.0.1", "10.42.0.2", "out")); err != nil {
		t.Fatal(err)
	}
	recvInner(t, conn, 2*time.Second)

	waitStat(t, "delivered", st.Delivered.Load, 1)
	waitStat(t, "wire tx", st.TxPackets.Load, 2) // RESPOND and the data packet
	if st.RxPackets.Load() < 3 || st.RxBytes.Load() == 0 {
		t.Fatalf("wire rx = %d packets %d bytes", st.RxPackets.Load(), st.RxBytes.Load())
	}
}

func TestNode_CountsDrops(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)
	st := h.node.Stats()

	if err := conn.Send(ipPacket(t, "10.42.0.99", "10.42.0.1", "spoofed")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.kernel.Write(ipPacket(t, "10.42.0.1", "10.42.0.77", "nowhere")); err != nil {
		t.Fatal(err)
	}
	waitStat(t, "spoofed", st.Dropped(dataplane.DropSpoofed).Load, 1)
	waitStat(t, "no route", st.Dropped(dataplane.DropNoRoute).Load, 1)
}

func TestStats_WriteMetrics(t *testing.T) {
	var st dataplane.Stats
	st.Peers.Store(2)
	st.RxPackets.Add(5)
	st.Dropped(dataplane.DropSpoofed).Add(3)

	var b strings.Builder
	if err := st.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE gran_peers gauge\ngran_peers 2\n",
		"gran_wire_rx_packets_total 5\n",
		`gran_dropped_packets_total{reason="spoofed"} 3` + "\n",
		`gran_dropped_packets_total{reason="no_route"} 0` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
}
