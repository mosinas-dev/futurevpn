package tun

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"
)

// fakeLink stands in for the utun kernel-control socket: it replays queued
// reads and records writes, so the framing can be tested without root.
type fakeLink struct {
	reads  [][]byte
	writes [][]byte
	closed bool
}

func (l *fakeLink) Read(p []byte) (int, error) {
	if len(l.reads) == 0 {
		return 0, io.EOF
	}
	pkt := l.reads[0]
	l.reads = l.reads[1:]
	return copy(p, pkt), nil
}

func (l *fakeLink) Write(p []byte) (int, error) {
	l.writes = append(l.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (l *fakeLink) Close() error { l.closed = true; return nil }

// framed prepends the 4-byte protocol family the kernel puts on utun reads.
func framed(family uint32, pkt []byte) []byte {
	out := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(out[:4], family)
	copy(out[4:], pkt)
	return out
}

func newTestUtun(t *testing.T, l *fakeLink) *utun {
	t.Helper()
	return newUtun(l, "utun9", 1380)
}

func TestUtun_ReadStripsProtocolPrefix(t *testing.T) {
	want := v4(t, "10.42.0.2", "10.42.0.1", 5)
	l := &fakeLink{reads: [][]byte{framed(2, want)}}
	d := newTestUtun(t, l)

	buf := make([]byte, 2048)
	n, err := d.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("read % x, want % x", buf[:n], want)
	}
}

func TestUtun_ReadRejectsRunt(t *testing.T) {
	// A datagram carrying only the prefix (or less) holds no packet.
	l := &fakeLink{reads: [][]byte{{0, 0, 0, 2}, {0, 0}}}
	d := newTestUtun(t, l)
	buf := make([]byte, 2048)
	for range 2 {
		if _, err := d.Read(buf); err != ErrShortPacket {
			t.Fatalf("err %v, want ErrShortPacket", err)
		}
	}
}

func TestUtun_ReadPropagatesLinkError(t *testing.T) {
	d := newTestUtun(t, &fakeLink{})
	if _, err := d.Read(make([]byte, 2048)); err != io.EOF {
		t.Fatalf("err %v, want io.EOF", err)
	}
}

func TestUtun_WriteAddsProtocolPrefix(t *testing.T) {
	tests := []struct {
		name   string
		pkt    []byte
		family uint32
	}{
		{"v4", v4(t, "10.42.0.2", "10.42.0.1", 5), 2},
		{"v6", v6(t, "fd00::2", "fd00::1"), 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := &fakeLink{}
			d := newTestUtun(t, l)
			n, err := d.Write(tt.pkt)
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			// The caller is told how much of *its* packet went out; the
			// prefix is the device's business.
			if n != len(tt.pkt) {
				t.Fatalf("wrote n=%d, want %d", n, len(tt.pkt))
			}
			if len(l.writes) != 1 {
				t.Fatalf("%d datagrams written, want 1", len(l.writes))
			}
			if !bytes.Equal(l.writes[0], framed(tt.family, tt.pkt)) {
				t.Fatalf("wire % x", l.writes[0])
			}
		})
	}
}

func TestUtun_WriteRejectsNonIP(t *testing.T) {
	l := &fakeLink{}
	d := newTestUtun(t, l)
	if _, err := d.Write([]byte{0x55, 1, 2, 3}); err != ErrIPVersion {
		t.Fatalf("err %v, want ErrIPVersion", err)
	}
	if len(l.writes) != 0 {
		t.Fatal("garbage handed to the kernel")
	}
}

func TestUtun_WriteRejectsOversize(t *testing.T) {
	l := &fakeLink{}
	d := newTestUtun(t, l)
	pkt := v4(t, "10.42.0.2", "10.42.0.1", 5)
	pkt = append(pkt, make([]byte, d.MTU())...)
	if _, err := d.Write(pkt); err != ErrTooLarge {
		t.Fatalf("err %v, want ErrTooLarge", err)
	}
	if len(l.writes) != 0 {
		t.Fatal("oversized packet handed to the kernel")
	}
}

func TestUtun_Accessors(t *testing.T) {
	l := &fakeLink{}
	d := newTestUtun(t, l)
	if d.Name() != "utun9" || d.MTU() != 1380 {
		t.Fatalf("name %q mtu %d", d.Name(), d.MTU())
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if !l.closed {
		t.Fatal("Close did not release the link")
	}
}

// TestOpen_RealDevice exercises the actual kernel control socket. Creating a
// utun needs root, so unprivileged runs skip it.
func TestOpen_RealDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("creating a utun device requires root")
	}
	d, err := Open(Config{MTU: 1380})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()
	if !strings.HasPrefix(d.Name(), "utun") {
		t.Fatalf("device name %q", d.Name())
	}
}

func TestOpen_RejectsBadMTU(t *testing.T) {
	if _, err := Open(Config{MTU: 0}); err != ErrConfig {
		t.Fatalf("err %v, want ErrConfig", err)
	}
}
