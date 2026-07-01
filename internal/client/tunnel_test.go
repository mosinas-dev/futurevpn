package client_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

const tunnelMTU = 1380

// innerPacket builds a minimal inner IPv4 packet carrying body.
func innerPacket(t *testing.T, src, dst, body string) []byte {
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

type tunnelHarness struct {
	ts     *testServer
	id     crypto.SignKeypair
	conn   *client.Conn
	kernel *tun.Mem
	tunRx  chan []byte
	stop   context.CancelFunc
	errc   chan error
	once   sync.Once
	runErr error
}

// wait collects Run's result once, so both the test and the cleanup can ask
// for it.
func (h *tunnelHarness) wait(t *testing.T) error {
	t.Helper()
	h.once.Do(func() {
		select {
		case h.runErr = <-h.errc:
		case <-time.After(2 * time.Second):
			t.Error("tunnel did not stop")
		}
	})
	return h.runErr
}

// startTunnel dials a test server and runs a tunnel loop over an in-memory
// device with the given policy.
func startTunnel(t *testing.T, p client.Policy) *tunnelHarness {
	t.Helper()
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(pub ed25519.PublicKey) bool { return pub.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	dev, kernel := tun.Pair("gran-test", tunnelMTU)
	tunnel := client.NewTunnel(conn, dev, p, slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(context.Background())
	h := &tunnelHarness{
		ts:     ts,
		id:     clientID,
		conn:   conn,
		kernel: kernel,
		tunRx:  make(chan []byte, 16),
		stop:   cancel,
		errc:   make(chan error, 1),
	}
	go func() { h.errc <- tunnel.Run(ctx) }()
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

func (h *tunnelHarness) readKernel(t *testing.T, within time.Duration) []byte {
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

func TestTunnel_CarriesPacketsBothWays(t *testing.T) {
	h := startTunnel(t, client.Policy{})

	// kernel -> tunnel -> server
	out := innerPacket(t, "10.42.0.2", "10.42.0.1", "up")
	if _, err := h.kernel.Write(out); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-h.ts.delivered:
		if !bytes.Equal(got, out) {
			t.Fatalf("server got % x, want % x", got, out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet from the device never reached the server")
	}

	// server -> tunnel -> kernel
	in := innerPacket(t, "10.42.0.1", "10.42.0.2", "down")
	h.ts.sendReq <- sendCmd{peer: h.id.PublicKey(), payload: in}
	if got := h.readKernel(t, 2*time.Second); !bytes.Equal(got, in) {
		t.Fatalf("device got % x, want % x", got, in)
	}
}

// An idle tunnel still has to speak, or the NAT mapping in front of it
// closes and the server can no longer reach back.
func TestTunnel_KeepsIdleTunnelAlive(t *testing.T) {
	h := startTunnel(t, client.Policy{Keepalive: 50 * time.Millisecond})

	deadline := time.Now().Add(2 * time.Second)
	for h.conn.SentPackets() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := h.conn.SentPackets(); got < 3 {
		t.Fatalf("idle tunnel sent %d packets, want at least 3", got)
	}
	// Nothing of that reaches the far side as data.
	select {
	case extra := <-h.ts.delivered:
		t.Fatalf("keepalive surfaced as data: %q", extra)
	default:
	}
}

// Spending the packet budget of an epoch rotates the keys without anyone
// asking.
func TestTunnel_RotatesOnPacketBudget(t *testing.T) {
	h := startTunnel(t, client.Policy{RekeyPackets: 3})

	for range 5 {
		if _, err := h.kernel.Write(innerPacket(t, "10.42.0.2", "10.42.0.1", "flood")); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.conn.Epoch() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if h.conn.Epoch() == 0 {
		t.Fatal("epoch never advanced after the packet budget was spent")
	}
}

// The timer trigger rotates a tunnel that is barely used.
func TestTunnel_RotatesOnTimer(t *testing.T) {
	h := startTunnel(t, client.Policy{RekeyAfter: 100 * time.Millisecond})

	deadline := time.Now().Add(3 * time.Second)
	for h.conn.Epoch() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if h.conn.Epoch() == 0 {
		t.Fatal("epoch never advanced on the timer")
	}
}

// A lost EPOCH_ACCEPT must not freeze the epoch.
func TestTunnel_RecoversFromLostAccept(t *testing.T) {
	h := startTunnel(t, client.Policy{
		RekeyAfter:   time.Hour,
		RekeyPackets: 3,
		RekeyRetry:   50 * time.Millisecond,
	})
	h.ts.dropReplies.Store(1)

	for range 3 {
		if _, err := h.kernel.Write(innerPacket(t, "10.42.0.2", "10.42.0.1", "spend")); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for h.conn.Epoch() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if h.conn.Epoch() == 0 {
		t.Fatal("epoch never advanced after the ACCEPT was lost")
	}

	in := innerPacket(t, "10.42.0.1", "10.42.0.2", "down-after-rekey")
	h.ts.sendReq <- sendCmd{peer: h.id.PublicKey(), payload: in}
	if got := h.readKernel(t, 2*time.Second); !bytes.Equal(got, in) {
		t.Fatalf("device got % x, want % x", got, in)
	}
}

func TestTunnel_StopsOnCancel(t *testing.T) {
	h := startTunnel(t, client.Policy{})
	h.stop()
	if err := h.wait(t); err != nil {
		t.Fatalf("Run: %v", err)
	}
}
