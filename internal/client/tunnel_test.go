package client_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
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
	return runTunnel(t, p, nil)
}

// startRedialingTunnel is startTunnel with a tunnel that reconnects on its own.
func startRedialingTunnel(t *testing.T, p client.Policy) *tunnelHarness {
	t.Helper()
	return runTunnel(t, p, redialTo)
}

// redialTo handshakes with the test server over a fresh socket.
func redialTo(ts *testServer, id crypto.SignKeypair, serverPub ed25519.PublicKey) client.Dialer {
	return func(context.Context) (*client.Conn, error) {
		cc, err := rawudp.Listen(netip.AddrPort{})
		if err != nil {
			return nil, err
		}
		conn, err := client.Dial(cc, ts.addr(), id, serverPub)
		if err != nil {
			cc.Close()
		}
		return conn, err
	}
}

type redialFactory func(ts *testServer, id crypto.SignKeypair, serverPub ed25519.PublicKey) client.Dialer

func runTunnel(t *testing.T, p client.Policy, redial redialFactory) *tunnelHarness {
	t.Helper()
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(pub ed25519.PublicKey) bool { return pub.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	dev, kernel := tun.Pair("gran-test", tunnelMTU)
	tunnel := client.NewTunnel(conn, dev, p, slog.New(slog.DiscardHandler))
	if redial != nil {
		tunnel.SetRedial(redial(ts, clientID, serverID.PublicKey()))
	}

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

// livenessPolicy probes often and declares the server dead quickly.
var livenessPolicy = client.Policy{Keepalive: 30 * time.Millisecond, DeadAfter: 300 * time.Millisecond}

// A live but idle server answers the probes, so the tunnel stays up.
func TestTunnel_IdleTunnelStaysUp(t *testing.T) {
	h := startTunnel(t, livenessPolicy)
	select {
	case err := <-h.errc:
		t.Fatalf("idle tunnel stopped: %v", err)
	case <-time.After(time.Second):
	}
}

// A server that stops answering is declared dead.
func TestTunnel_DetectsDeadServer(t *testing.T) {
	h := startTunnel(t, livenessPolicy)
	h.ts.dropReplies.Store(1 << 30)
	if err := h.wait(t); !errors.Is(err, client.ErrSessionDead) {
		t.Fatalf("Run: %v, want ErrSessionDead", err)
	}
}

// After the server loses the session, the tunnel handshakes again and
// traffic flows without touching the device.
func TestTunnel_ReconnectsAfterServerRestart(t *testing.T) {
	h := startRedialingTunnel(t, livenessPolicy)
	h.ts.forget()

	pkt := innerPacket(t, "10.42.0.2", "10.42.0.1", "after-restart")
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case got := <-h.ts.delivered:
			if bytes.Equal(got, pkt) {
				return
			}
		case <-tick.C:
			if _, err := h.kernel.Write(pkt); err != nil {
				t.Fatal(err)
			}
		case err := <-h.errc:
			t.Fatalf("tunnel stopped instead of reconnecting: %v", err)
		case <-deadline:
			t.Fatal("traffic never resumed after the server restart")
		}
	}
}

// Stopping the tunnel tells the server, which drops the session at once.
func TestTunnel_ClosesSessionOnStop(t *testing.T) {
	h := startTunnel(t, client.Policy{})
	if h.ts.peers() != 1 {
		t.Fatal("no session before stop")
	}
	h.stop()
	if err := h.wait(t); err != nil {
		t.Fatalf("Run: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.ts.peers() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := h.ts.peers(); n != 0 {
		t.Fatalf("server still holds %d sessions after the client stopped", n)
	}
}

// At the default ratio of three probes per DeadAfter, one lost reply is not fatal.
func TestTunnel_SurvivesOneLostProbe(t *testing.T) {
	h := startTunnel(t, client.Policy{Keepalive: 100 * time.Millisecond, DeadAfter: time.Nanosecond})
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		h.ts.dropReplies.Store(1)
		select {
		case err := <-h.errc:
			t.Fatalf("one lost reply killed the tunnel: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Stopping while the server is unreachable does not wait for the redial.
func TestTunnel_StopsDuringReconnect(t *testing.T) {
	dialing := make(chan struct{}, 1)
	h := runTunnel(t, livenessPolicy, func(*testServer, crypto.SignKeypair, ed25519.PublicKey) client.Dialer {
		return func(ctx context.Context) (*client.Conn, error) {
			select {
			case dialing <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	h.ts.dropReplies.Store(1 << 30)
	select {
	case <-dialing:
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel never started to reconnect")
	}
	h.stop()
	if err := h.wait(t); err != nil {
		t.Fatalf("Run: %v", err)
	}
}
