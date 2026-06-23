package tun

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// Linux hands out TUN interfaces from a single clone device: open it, then
// TUNSETIFF names the interface and picks its mode. IFF_NO_PI drops the
// 4-byte packet-info header, so reads and writes are bare IP packets.
const (
	tunDevice = "/dev/net/tun"
	tunSetIff = 0x400454ca

	iffTun  = 0x0001
	iffNoPI = 0x1000

	ifNameSize = 16 // IFNAMSIZ, including the terminating NUL
)

// ifreq is struct ifreq as TUNSETIFF reads it: a name in, the name the
// kernel actually assigned back out. The padding covers the rest of the
// union so the kernel's fixed-size copy stays inside our memory.
type ifreq struct {
	name  [ifNameSize]byte
	flags uint16
	_     [22]byte
}

// newIfreq builds the request for one interface. An empty name lets the
// kernel choose (tun0, tun1, …).
func newIfreq(name string, flags uint16) (ifreq, error) {
	if len(name) >= ifNameSize {
		return ifreq{}, ErrConfig // no room for the NUL terminator
	}
	req := ifreq{flags: flags}
	copy(req.name[:], name)
	return req, nil
}

// linuxTun is a TUN device on Linux. With IFF_NO_PI the kernel framing is
// empty, so the device only enforces the contract: valid IP, within MTU.
type linuxTun struct {
	link io.ReadWriteCloser
	name string
	mtu  int
}

var _ Device = (*linuxTun)(nil)

func newLinuxTun(link io.ReadWriteCloser, name string, mtu int) *linuxTun {
	return &linuxTun{link: link, name: name, mtu: mtu}
}

func openDevice(cfg Config) (Device, error) {
	req, err := newIfreq(cfg.Name, iffTun|iffNoPI)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(tunDevice, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open %s: %w", tunDevice, err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIff, uintptr(unsafe.Pointer(&req))); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF: %w", errno)
	}
	// Non-blocking hands the fd to the runtime poller, so Close unblocks a
	// reader instead of leaving it stuck in the kernel.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	name := string(bytes.TrimRight(req.name[:], "\x00"))
	return newLinuxTun(os.NewFile(uintptr(fd), name), name, cfg.MTU), nil
}

func (d *linuxTun) Read(pkt []byte) (int, error) { return d.link.Read(pkt) }

func (d *linuxTun) Write(pkt []byte) (int, error) {
	if _, err := ParseIPHeader(pkt); err != nil {
		return 0, err
	}
	if len(pkt) > d.mtu {
		return 0, ErrTooLarge
	}
	return d.link.Write(pkt)
}

func (d *linuxTun) Name() string { return d.name }
func (d *linuxTun) MTU() int     { return d.mtu }
func (d *linuxTun) Close() error { return d.link.Close() }
