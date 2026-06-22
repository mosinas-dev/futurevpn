package tun_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/tun"
)

// v4 builds a well-formed IPv4 header of ihl words with the given addresses.
func v4(t testing.TB, src, dst string, ihl int) []byte {
	t.Helper()
	pkt := make([]byte, ihl*4)
	pkt[0] = 0x40 | byte(ihl)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], netip.MustParseAddr(src).AsSlice())
	copy(pkt[16:20], netip.MustParseAddr(dst).AsSlice())
	return pkt
}

// v6 builds a well-formed IPv6 header with the given addresses.
func v6(t testing.TB, src, dst string) []byte {
	t.Helper()
	pkt := make([]byte, 40)
	pkt[0] = 0x60
	pkt[6] = 17 // next header: UDP
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], netip.MustParseAddr(src).AsSlice())
	copy(pkt[24:40], netip.MustParseAddr(dst).AsSlice())
	return pkt
}

func TestParseIPHeader_V4(t *testing.T) {
	h, err := tun.ParseIPHeader(v4(t, "10.42.0.2", "10.42.0.1", 5))
	if err != nil {
		t.Fatalf("ParseIPHeader: %v", err)
	}
	if h.Version != 4 {
		t.Fatalf("version %d, want 4", h.Version)
	}
	if h.Src != netip.MustParseAddr("10.42.0.2") || h.Dst != netip.MustParseAddr("10.42.0.1") {
		t.Fatalf("got %v -> %v", h.Src, h.Dst)
	}
	// Addresses must come back as native 4-byte form so they compare equal
	// to parsed IPv4 prefixes and work as map keys.
	if !h.Dst.Is4() {
		t.Fatalf("dst %v is not a 4-byte address", h.Dst)
	}
}

func TestParseIPHeader_V4WithOptions(t *testing.T) {
	// Options push the payload out but leave the addresses in place.
	h, err := tun.ParseIPHeader(v4(t, "192.0.2.9", "198.51.100.4", 8))
	if err != nil {
		t.Fatalf("ParseIPHeader: %v", err)
	}
	if h.Src != netip.MustParseAddr("192.0.2.9") || h.Dst != netip.MustParseAddr("198.51.100.4") {
		t.Fatalf("got %v -> %v", h.Src, h.Dst)
	}
}

func TestParseIPHeader_V6(t *testing.T) {
	h, err := tun.ParseIPHeader(v6(t, "fd00::2", "fd00::1"))
	if err != nil {
		t.Fatalf("ParseIPHeader: %v", err)
	}
	if h.Version != 6 {
		t.Fatalf("version %d, want 6", h.Version)
	}
	if h.Src != netip.MustParseAddr("fd00::2") || h.Dst != netip.MustParseAddr("fd00::1") {
		t.Fatalf("got %v -> %v", h.Src, h.Dst)
	}
}

func TestParseIPHeader_Rejects(t *testing.T) {
	tests := []struct {
		name string
		pkt  []byte
		want error
	}{
		{"empty", nil, tun.ErrShortPacket},
		{"truncated v4", v4(t, "10.42.0.2", "10.42.0.1", 5)[:19], tun.ErrShortPacket},
		{"truncated v6", v6(t, "fd00::2", "fd00::1")[:39], tun.ErrShortPacket},
		{"version 5", []byte{0x55, 0, 0, 0}, tun.ErrIPVersion},
		{"version 0", make([]byte, 40), tun.ErrIPVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tun.ParseIPHeader(tt.pkt); err != tt.want {
				t.Fatalf("err %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseIPHeader_RejectsShortIHL(t *testing.T) {
	// An IHL below 5 words claims a header shorter than IPv4 allows.
	pkt := v4(t, "10.42.0.2", "10.42.0.1", 5)
	pkt[0] = 0x44
	if _, err := tun.ParseIPHeader(pkt); err != tun.ErrMalformed {
		t.Fatalf("err %v, want ErrMalformed", err)
	}
}

func TestParseIPHeader_RejectsHeaderPastEnd(t *testing.T) {
	// IHL claims 15 words but only 5 are present.
	pkt := v4(t, "10.42.0.2", "10.42.0.1", 5)
	pkt[0] = 0x4f
	if _, err := tun.ParseIPHeader(pkt); err != tun.ErrShortPacket {
		t.Fatalf("err %v, want ErrShortPacket", err)
	}
}

func FuzzParseIPHeader(f *testing.F) {
	f.Add(v4(f, "10.42.0.2", "10.42.0.1", 5))
	f.Add(v6(f, "fd00::2", "fd00::1"))
	f.Add([]byte{0x45})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		h, err := tun.ParseIPHeader(pkt)
		if err != nil {
			return
		}
		if h.Version != 4 && h.Version != 6 {
			t.Fatalf("accepted version %d", h.Version)
		}
		if !h.Src.IsValid() || !h.Dst.IsValid() {
			t.Fatalf("accepted packet with invalid address: %v -> %v", h.Src, h.Dst)
		}
	})
}
