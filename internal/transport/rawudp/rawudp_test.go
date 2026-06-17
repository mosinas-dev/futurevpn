package rawudp_test

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
)

func loopback(t *testing.T) *rawudp.Conn {
	t.Helper()
	c, err := rawudp.Listen(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestConn_RoundTrip(t *testing.T) {
	a, b := loopback(t), loopback(t)

	if err := b.WriteTo([]byte("ping"), a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := a.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], []byte("ping")) {
		t.Fatalf("got %q", buf[:n])
	}
	if from != b.LocalAddr() {
		t.Fatalf("from = %v, want %v", from, b.LocalAddr())
	}

	// Reply along the reported source address.
	if err := a.WriteTo([]byte("pong"), from); err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = b.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], []byte("pong")) {
		t.Fatalf("reply = %q", buf[:n])
	}
}

func TestConn_MTUSizedPacket(t *testing.T) {
	a, b := loopback(t), loopback(t)
	payload := bytes.Repeat([]byte{0x5A}, 1380)
	if err := b.WriteTo(payload, a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := a.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatal("MTU-sized packet did not round-trip intact")
	}
}

func TestConn_ReadDeadline(t *testing.T) {
	a := loopback(t)
	_ = a.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err := a.ReadFrom(make([]byte, 64))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
}

func TestConn_CloseUnblocksRead(t *testing.T) {
	a := loopback(t)
	errc := make(chan error, 1)
	go func() {
		_, _, err := a.ReadFrom(make([]byte, 64))
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := a.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("ReadFrom returned nil after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom did not unblock after Close")
	}
}

func TestConn_LocalAddrValid(t *testing.T) {
	a := loopback(t)
	if !a.LocalAddr().IsValid() || a.LocalAddr().Port() == 0 {
		t.Fatalf("invalid local addr %v", a.LocalAddr())
	}
}
