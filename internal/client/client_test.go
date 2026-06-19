package client_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
)

// testServer runs a control.Engine over a UDP socket in a single goroutine.
// The engine is not concurrency-safe, so all access is funnelled through the
// loop: inbound packets, and send requests from the test via sendReq.
type testServer struct {
	conn      *rawudp.Conn
	delivered chan []byte
	sendReq   chan sendCmd
	stop      chan struct{}
	done      chan struct{}
}

type sendCmd struct {
	peer    ed25519.PublicKey
	payload []byte
}

func startServer(t *testing.T, id crypto.SignKeypair, allow func(ed25519.PublicKey) bool, opts ...func(*control.Engine)) *testServer {
	t.Helper()
	conn, err := rawudp.Listen(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	eng := control.NewEngine(id, allow, time.Now)
	for _, opt := range opts {
		opt(eng)
	}
	ts := &testServer{
		conn:      conn,
		delivered: make(chan []byte, 16),
		sendReq:   make(chan sendCmd, 16),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	go ts.loop(eng)
	t.Cleanup(func() {
		close(ts.stop)
		conn.Close()
		<-ts.done
	})
	return ts
}

func (ts *testServer) loop(eng *control.Engine) {
	defer close(ts.done)
	buf := make([]byte, 2048)
	for {
		select {
		case <-ts.stop:
			return
		case cmd := <-ts.sendReq:
			if out, ok, _ := eng.SealFor(cmd.peer, cmd.payload); ok {
				_ = ts.conn.WriteTo(out.Packet, out.To)
			}
		default:
		}

		_ = ts.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		n, from, err := ts.conn.ReadFrom(buf)
		if err != nil {
			continue // deadline or closed; loop re-checks stop
		}
		out, deliver, _ := eng.Handle(append([]byte(nil), buf[:n]...), from)
		for _, o := range out {
			_ = ts.conn.WriteTo(o.Packet, o.To)
		}
		for _, d := range deliver {
			ts.delivered <- append([]byte(nil), d...)
		}
	}
}

func (ts *testServer) addr() netip.AddrPort { return ts.conn.LocalAddr() }

func dialClient(t *testing.T, ts *testServer, id crypto.SignKeypair, serverPub ed25519.PublicKey) *client.Conn {
	t.Helper()
	cc, err := rawudp.Listen(netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.Dial(cc, ts.addr(), id, serverPub)
	if err != nil {
		cc.Close()
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestDial_AndDataExchange(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	// client -> server
	if err := conn.Send([]byte("hello from client")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ts.delivered:
		if !bytes.Equal(got, []byte("hello from client")) {
			t.Fatalf("server delivered %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not deliver client data")
	}

	// server -> client
	ts.sendReq <- sendCmd{peer: clientID.PublicKey(), payload: []byte("hello from server")}
	if got := recvData(t, conn, 2*time.Second); !bytes.Equal(got, []byte("hello from server")) {
		t.Fatalf("client received %q", got)
	}
}

func TestDial_RejectsWrongServerKey(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	wrong, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })

	cc, _ := rawudp.Listen(netip.AddrPort{})
	defer cc.Close()
	_, err := client.Dial(cc, ts.addr(), clientID, wrong.PublicKey())
	if !errors.Is(err, handshake.ErrServerIdentity) {
		t.Fatalf("expected ErrServerIdentity, got %v", err)
	}
}

func TestDial_RekeyOverWire(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	if err := conn.Rekey(); err != nil {
		t.Fatal(err)
	}
	// Process the EPOCH_ACCEPT the server sends back.
	deadline := time.Now().Add(2 * time.Second)
	for conn.Epoch() == 0 && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 2048)
		if _, err := conn.Recv(buf); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	}
	if conn.Epoch() != 1 {
		t.Fatalf("client did not advance epoch: %d", conn.Epoch())
	}

	// Data still flows under the new epoch.
	_ = conn.SetReadDeadline(time.Time{})
	if err := conn.Send([]byte("post-rekey")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ts.delivered:
		if !bytes.Equal(got, []byte("post-rekey")) {
			t.Fatalf("delivered %q after rekey", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("data did not flow after rekey")
	}
}

// A loaded server answers the first INIT with CHALLENGE; Dial must mine the
// solution, retry, and come up with a working tunnel — transparently.
func TestDial_SolvesChallengeUnderLoad(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	guard, err := pow.NewGuard(8)
	if err != nil {
		t.Fatal(err)
	}
	ts := startServer(t, serverID,
		func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) },
		func(e *control.Engine) { e.SetGuard(guard, 0) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	if err := conn.Send([]byte("through the challenge")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ts.delivered:
		if !bytes.Equal(got, []byte("through the challenge")) {
			t.Fatalf("server delivered %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no data delivered after challenged dial")
	}
}

// recvData loops Recv until a DATA payload arrives or the deadline passes.
func recvData(t *testing.T, conn *client.Conn, within time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(within)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		data, err := conn.Recv(buf)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if len(data) > 0 {
			return data[0]
		}
	}
	t.Fatal("no data received within deadline")
	return nil
}
