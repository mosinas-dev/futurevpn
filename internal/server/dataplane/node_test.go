package dataplane_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

const testMTU = 1380

// ipPacket builds a minimal inner IPv4 packet carrying body.
func ipPacket(t *testing.T, src, dst, body string) []byte {
	t.Helper()
	pkt := make([]byte, 20+len(body))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], netip.MustParseAddr(src).AsSlice())
	copy(pkt[16:20], netip.MustParseAddr(dst).AsSlice())
	copy(pkt[20:], body)
	return pkt
}

type nodeHarness struct {
	clientID crypto.SignKeypair
	serverID crypto.SignKeypair
	addr     netip.AddrPort
	route    netip.Prefix
	node     *dataplane.Node
	kernel   *tun.Mem    // the side of the pair the "kernel" would hold
	tunRx    chan []byte // everything the node writes to the kernel
	stop     context.CancelFunc
	errc     chan error
	once     sync.Once
	runErr   error
}

// wait collects Run's result once, so both the test and the cleanup can ask
// for it.
func (h *nodeHarness) wait(t *testing.T) error {
	t.Helper()
	h.once.Do(func() {
		select {
		case h.runErr = <-h.errc:
		case <-time.After(2 * time.Second):
			t.Error("node did not stop")
		}
	})
	return h.runErr
}

// startNode brings up a server node on a real UDP socket with an in-memory
// TUN, routing clientAddr to the test client.
func startNode(t *testing.T, clientRoute netip.Prefix) *nodeHarness {
	t.Helper()
	clientID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := crypto.GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := rawudp.Listen(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	eng := control.NewEngine(serverID, func(p ed25519.PublicKey) bool {
		return p.Equal(clientID.PublicKey())
	}, time.Now)

	routes := dataplane.NewTable()
	if err := routes.Add(clientID.PublicKey(), clientRoute); err != nil {
		t.Fatal(err)
	}

	dev, kernel := tun.Pair("gran-test", testMTU)
	// Discard logs: a dropped-packet warning is expected in several tests.
	node := dataplane.NewNode(conn, dev, eng, routes, slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(context.Background())
	h := &nodeHarness{
		clientID: clientID,
		serverID: serverID,
		addr:     conn.LocalAddr(),
		route:    clientRoute,
		node:     node,
		kernel:   kernel,
		tunRx:    make(chan []byte, 16),
		stop:     cancel,
		errc:     make(chan error, 1),
	}
	go func() { h.errc <- node.Run(ctx) }()
	// One drainer owns the kernel side, so a timed-out read never leaves a
	// goroutine behind to swallow the next test's packet.
	go func() {
		defer close(h.tunRx)
		buf := make([]byte, 2048)
		for {
			size, err := kernel.Read(buf)
			if err != nil {
				return
			}
			h.tunRx <- append([]byte(nil), buf[:size]...)
		}
	}()
	t.Cleanup(func() {
		cancel()
		h.wait(t)
		kernel.Close()
	})
	return h
}

func (h *nodeHarness) dial(t *testing.T) *client.Conn {
	t.Helper()
	cc, err := rawudp.Listen(netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.Dial(cc, h.addr, h.clientID, h.serverID.PublicKey())
	if err != nil {
		cc.Close()
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	// Dial returns once CONFIRM is sent, which the server may not have
	// processed yet. A probe that comes out the other side proves the
	// session is up on both ends before the test starts measuring.
	probe := ipPacket(t, h.route.Addr().String(), "10.42.0.1", "probe")
	for range 10 {
		if err := conn.Send(probe); err != nil {
			t.Fatal(err)
		}
		if got := h.readKernel(t, 200*time.Millisecond); got != nil {
			if !bytes.Equal(got, probe) {
				t.Fatalf("unexpected packet on the kernel side: % x", got)
			}
			return conn
		}
	}
	t.Fatal("session never came up")
	return nil
}

// readKernel waits for one packet to surface on the TUN side, or gives up.
func (h *nodeHarness) readKernel(t *testing.T, within time.Duration) []byte {
	t.Helper()
	select {
	case pkt, ok := <-h.tunRx:
		if !ok {
			t.Fatal("kernel side closed")
		}
		return pkt
	case <-time.After(within):
		return nil
	}
}

func TestNode_ForwardsPeerTrafficToTUN(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	want := ipPacket(t, "10.42.0.2", "10.42.0.1", "ping")
	if err := conn.Send(want); err != nil {
		t.Fatal(err)
	}
	got := h.readKernel(t, 2*time.Second)
	if !bytes.Equal(got, want) {
		t.Fatalf("TUN got % x, want % x", got, want)
	}
}

func TestNode_ForwardsTUNTrafficToPeer(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	want := ipPacket(t, "10.42.0.1", "10.42.0.2", "pong")
	if _, err := h.kernel.Write(want); err != nil {
		t.Fatal(err)
	}
	if got := recvInner(t, conn, 2*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("client got % x, want % x", got, want)
	}
}

// A peer may only speak for the addresses its key is routed: a forged
// source is dropped instead of reaching the kernel.
func TestNode_DropsSpoofedSource(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	if err := conn.Send(ipPacket(t, "10.42.0.99", "10.42.0.1", "spoofed")); err != nil {
		t.Fatal(err)
	}
	if got := h.readKernel(t, 500*time.Millisecond); got != nil {
		t.Fatalf("spoofed packet reached the TUN: % x", got)
	}
}

// Nothing is routed to an address no peer claims.
func TestNode_DropsUnroutableDestination(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	if _, err := h.kernel.Write(ipPacket(t, "10.42.0.1", "10.42.0.77", "nowhere")); err != nil {
		t.Fatal(err)
	}
	if got := recvInner(t, conn, 500*time.Millisecond); got != nil {
		t.Fatalf("unroutable packet was delivered: % x", got)
	}
}

// Garbage on the TUN never reaches the crypto layer.
func TestNode_SurvivesJunkFromTUN(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	conn := h.dial(t)

	if _, err := h.kernel.WriteRaw([]byte{0x00, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	// The node keeps working afterwards.
	want := ipPacket(t, "10.42.0.1", "10.42.0.2", "still here")
	if _, err := h.kernel.Write(want); err != nil {
		t.Fatal(err)
	}
	if got := recvInner(t, conn, 2*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("node stopped forwarding after junk: % x", got)
	}
}

func TestNode_StopsOnContextCancel(t *testing.T) {
	h := startNode(t, netip.MustParsePrefix("10.42.0.2/32"))
	h.stop()
	if err := h.wait(t); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// recvInner loops the client until an inner packet arrives or time runs out.
func recvInner(t *testing.T, conn *client.Conn, within time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(within)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		data, err := conn.Recv(buf)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if len(data) > 0 {
			return data[0]
		}
	}
	return nil
}
