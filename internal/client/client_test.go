package client_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
	"github.com/mosinas-dev/futurevpn/internal/wire"
)

// testServer runs a control.Engine over a UDP socket in a single goroutine.
// The engine is not concurrency-safe, so all access is funnelled through the
// loop: inbound packets, and send requests from the test via sendReq.
type testServer struct {
	conn      *rawudp.Conn
	delivered chan []byte
	sendReq   chan sendCmd
	restart   chan struct{}
	peersReq  chan chan int
	stop      chan struct{}
	done      chan struct{}

	newEngine func() *control.Engine

	// dropReplies is how many of the next engine replies are lost.
	dropReplies atomic.Int32
	// dropConfirms is how many of the next CONFIRM messages are lost.
	dropConfirms atomic.Int32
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
	ts := &testServer{
		conn:      conn,
		delivered: make(chan []byte, 16),
		sendReq:   make(chan sendCmd, 16),
		restart:   make(chan struct{}),
		peersReq:  make(chan chan int),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		newEngine: func() *control.Engine {
			eng := control.NewEngine(id, allow, time.Now)
			for _, opt := range opts {
				opt(eng)
			}
			return eng
		},
	}
	go ts.loop(ts.newEngine())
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
		case <-ts.restart:
			eng = ts.newEngine()
		case reply := <-ts.peersReq:
			reply <- eng.Peers()
		default:
		}

		_ = ts.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		n, from, err := ts.conn.ReadFrom(buf)
		if err != nil {
			continue // deadline or closed; loop re-checks stop
		}
		if typ, _, err := wire.ParseHeader(buf[:n]); err == nil && typ == wire.MsgConfirm && ts.dropConfirms.Load() > 0 {
			ts.dropConfirms.Add(-1)
			continue
		}
		out, in, _ := eng.Handle(append([]byte(nil), buf[:n]...), from)
		for _, o := range out {
			if ts.dropReplies.Load() > 0 {
				ts.dropReplies.Add(-1)
				continue
			}
			_ = ts.conn.WriteTo(o.Packet, o.To)
		}
		for _, d := range in.Data {
			ts.delivered <- append([]byte(nil), d...)
		}
	}
}

func (ts *testServer) addr() netip.AddrPort { return ts.conn.LocalAddr() }

// forget simulates a server restart: every session is lost, the identity stays.
func (ts *testServer) forget() { ts.restart <- struct{}{} }

func (ts *testServer) peers() int {
	reply := make(chan int)
	ts.peersReq <- reply
	return <-reply
}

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

// A lost CONFIRM must not leave the client with a tunnel the server lacks.
func TestDial_SurvivesLostConfirm(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	ts.dropConfirms.Store(1)
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	if err := conn.Send([]byte("after lost confirm")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ts.delivered:
		if !bytes.Equal(got, []byte("after lost confirm")) {
			t.Fatalf("server delivered %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never got the session the client thinks it has")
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

// A keepalive carries no payload: it exists to hold the NAT mapping open,
// and must leave the session in a state where data still flows.
func TestConn_KeepaliveDeliversNothing(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	for range 3 {
		if err := conn.Keepalive(); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.Send([]byte("after keepalives")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ts.delivered:
		if !bytes.Equal(got, []byte("after keepalives")) {
			t.Fatalf("server delivered %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel stopped carrying data after keepalives")
	}
	select {
	case extra := <-ts.delivered:
		t.Fatalf("keepalive surfaced as data: %q", extra)
	default:
	}
}

// The loop rotates on packet count and on a timer, so it needs to see how
// far the current epoch has gone and whether a proposal is outstanding.
func TestConn_RotationSignals(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	if conn.RekeyPending() {
		t.Fatal("fresh tunnel has a pending proposal")
	}
	before := conn.SentPackets()
	if err := conn.Send([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if conn.SentPackets() != before+1 {
		t.Fatalf("sent counter = %d, want %d", conn.SentPackets(), before+1)
	}

	if err := conn.Rekey(); err != nil {
		t.Fatal(err)
	}
	if !conn.RekeyPending() {
		t.Fatal("proposal not pending after Rekey")
	}
	deadline := time.Now().Add(2 * time.Second)
	for conn.RekeyPending() && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 2048)
		if _, err := conn.Recv(buf); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	}
	if conn.RekeyPending() {
		t.Fatal("proposal never accepted")
	}
	if conn.SentPackets() != 0 {
		t.Fatalf("counter %d after rotation", conn.SentPackets())
	}
}

// The tunnel loop reads and writes from different goroutines, so a Conn has
// to tolerate that: this test exists for the race detector.
func TestConn_ConcurrentSendAndRecv(t *testing.T) {
	clientID, _ := crypto.GenerateSignKeypair()
	serverID, _ := crypto.GenerateSignKeypair()
	ts := startServer(t, serverID, func(p ed25519.PublicKey) bool { return p.Equal(clientID.PublicKey()) })
	conn := dialClient(t, ts, clientID, serverID.PublicKey())

	const rounds = 100
	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() { // outbound
		defer wg.Done()
		for range rounds {
			if err := conn.Send([]byte("out")); err != nil {
				return
			}
		}
	}()

	wg.Add(1)
	go func() { // inbound
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := conn.Recv(buf); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
		}
	}()

	wg.Add(1)
	go func() { // server side keeps traffic coming back
		defer wg.Done()
		for range rounds {
			select {
			case ts.sendReq <- sendCmd{peer: clientID.PublicKey(), payload: []byte("back")}:
			case <-stop:
				return
			}
		}
	}()

	// Drain deliveries so the server loop never blocks on its queue.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ts.delivered:
			case <-stop:
				return
			}
		}
	}()

	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
	if conn.SentPackets() == 0 {
		t.Fatal("nothing was sent")
	}
}
