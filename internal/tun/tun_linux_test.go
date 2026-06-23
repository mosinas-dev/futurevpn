package tun

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// fakeLink stands in for the /dev/net/tun file: it replays queued reads and
// records writes, so the device logic can be tested without root.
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

func newTestTun(t *testing.T, l *fakeLink) *linuxTun {
	t.Helper()
	return newLinuxTun(l, "gran0", 1380)
}

// With IFF_NO_PI the kernel adds no header, so packets cross untouched.
func TestLinuxTun_ReadIsBare(t *testing.T) {
	want := v4(t, "10.42.0.2", "10.42.0.1", 5)
	d := newTestTun(t, &fakeLink{reads: [][]byte{want}})

	buf := make([]byte, 2048)
	n, err := d.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("read % x, want % x", buf[:n], want)
	}
}

func TestLinuxTun_ReadPropagatesLinkError(t *testing.T) {
	d := newTestTun(t, &fakeLink{})
	if _, err := d.Read(make([]byte, 2048)); err != io.EOF {
		t.Fatalf("err %v, want io.EOF", err)
	}
}

func TestLinuxTun_WriteIsBare(t *testing.T) {
	for _, pkt := range [][]byte{
		v4(t, "10.42.0.2", "10.42.0.1", 5),
		v6(t, "fd00::2", "fd00::1"),
	} {
		l := &fakeLink{}
		d := newTestTun(t, l)
		n, err := d.Write(pkt)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		if n != len(pkt) {
			t.Fatalf("wrote n=%d, want %d", n, len(pkt))
		}
		if len(l.writes) != 1 || !bytes.Equal(l.writes[0], pkt) {
			t.Fatalf("wire %v", l.writes)
		}
	}
}

func TestLinuxTun_WriteRejectsNonIP(t *testing.T) {
	l := &fakeLink{}
	d := newTestTun(t, l)
	if _, err := d.Write([]byte{0x55, 1, 2, 3}); err != ErrIPVersion {
		t.Fatalf("err %v, want ErrIPVersion", err)
	}
	if len(l.writes) != 0 {
		t.Fatal("garbage handed to the kernel")
	}
}

func TestLinuxTun_WriteRejectsOversize(t *testing.T) {
	l := &fakeLink{}
	d := newTestTun(t, l)
	pkt := append(v4(t, "10.42.0.2", "10.42.0.1", 5), make([]byte, d.MTU())...)
	if _, err := d.Write(pkt); err != ErrTooLarge {
		t.Fatalf("err %v, want ErrTooLarge", err)
	}
	if len(l.writes) != 0 {
		t.Fatal("oversized packet handed to the kernel")
	}
}

func TestLinuxTun_Accessors(t *testing.T) {
	l := &fakeLink{}
	d := newTestTun(t, l)
	if d.Name() != "gran0" || d.MTU() != 1380 {
		t.Fatalf("name %q mtu %d", d.Name(), d.MTU())
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if !l.closed {
		t.Fatal("Close did not release the link")
	}
}

func TestNewIfreq(t *testing.T) {
	req, err := newIfreq("gran0", iffTun|iffNoPI)
	if err != nil {
		t.Fatalf("newIfreq: %v", err)
	}
	if got := string(bytes.TrimRight(req.name[:], "\x00")); got != "gran0" {
		t.Fatalf("name %q", got)
	}
	if req.flags != iffTun|iffNoPI {
		t.Fatalf("flags %#x", req.flags)
	}
	// An empty name asks the kernel to pick one.
	if _, err := newIfreq("", iffTun); err != nil {
		t.Fatalf("empty name: %v", err)
	}
}

func TestNewIfreq_RejectsLongName(t *testing.T) {
	// The name field is 16 bytes and must stay NUL-terminated.
	if _, err := newIfreq(strings.Repeat("g", 15), iffTun); err != nil {
		t.Fatalf("15-char name: %v", err)
	}
	if _, err := newIfreq(strings.Repeat("g", 16), iffTun); err != ErrConfig {
		t.Fatalf("err %v, want ErrConfig", err)
	}
}

// TestOpen_RealDevice exercises /dev/net/tun. It needs root and the device
// node, so ordinary runs skip it.
func TestOpen_RealDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("creating a TUN device requires root")
	}
	if _, err := os.Stat(tunDevice); errors.Is(err, os.ErrNotExist) {
		t.Skip("no " + tunDevice + " in this environment")
	}
	d, err := Open(Config{Name: "gran-t0", MTU: 1380})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()
	if d.Name() != "gran-t0" {
		t.Fatalf("device name %q", d.Name())
	}
}

func TestOpen_RejectsBadMTU(t *testing.T) {
	if _, err := Open(Config{MTU: 0}); err != ErrConfig {
		t.Fatalf("err %v, want ErrConfig", err)
	}
}
