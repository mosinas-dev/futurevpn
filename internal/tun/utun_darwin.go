package tun

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// macOS exposes TUN interfaces through a kernel control socket rather than a
// device node: open AF_SYSTEM/SYSPROTO_CONTROL, ask the kernel for the id
// registered under utunControlName, then connect to unit N to get utun(N-1).
const (
	sysprotoControl = 2 // SYSPROTO_CONTROL
	afSysControl    = 2 // AF_SYS_CONTROL, the sockaddr_ctl sub-family
	ctliocginfo     = 0xc0644e03
	utunControlName = "com.apple.net.utun_control"

	// utunPrefixSize is the 4-byte protocol family the kernel puts in front
	// of every packet on this socket.
	utunPrefixSize = 4

	// maxUtunUnit bounds the search for a free interface.
	maxUtunUnit = 256

	// minReadBuffer covers the interface MTU the kernel starts with, so a
	// packet that predates our own MTU is not silently truncated.
	minReadBuffer = 1500
)

// ctlInfo is struct ctl_info: a control name in, its id out.
type ctlInfo struct {
	id   uint32
	name [96]byte
}

// sockaddrCtl is struct sockaddr_ctl, the address of one kernel control unit.
type sockaddrCtl struct {
	length   uint8
	family   uint8
	sysaddr  uint16
	id       uint32
	unit     uint32
	reserved [5]uint32
}

// utun is a macOS TUN device. It hides the protocol prefix so callers see
// bare IP packets, matching Device on every platform.
type utun struct {
	link io.ReadWriteCloser
	name string
	mtu  int
	rbuf []byte // read staging: the kernel prefix lands here, not in pkt
	wbuf []byte // write staging: prefix + packet in one datagram
}

var _ Device = (*utun)(nil)

func newUtun(link io.ReadWriteCloser, name string, mtu int) *utun {
	return &utun{
		link: link,
		name: name,
		mtu:  mtu,
		rbuf: make([]byte, max(mtu, minReadBuffer)+utunPrefixSize),
		wbuf: make([]byte, mtu+utunPrefixSize),
	}
}

func openDevice(cfg Config) (Device, error) {
	units, err := unitCandidates(cfg.Name)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, unit := range units {
		f, err := dialUtun(unit)
		if err != nil {
			lastErr = err
			continue // unit busy: try the next one
		}
		return newUtun(f, fmt.Sprintf("utun%d", unit-1), cfg.MTU), nil
	}
	return nil, fmt.Errorf("tun: no utun unit available: %w", lastErr)
}

// unitCandidates turns a requested name into the control units to try. The
// kernel numbers units from 1, so utunN lives on unit N+1.
func unitCandidates(name string) ([]uint32, error) {
	if name == "" {
		units := make([]uint32, 0, maxUtunUnit)
		for i := range maxUtunUnit {
			units = append(units, uint32(i)+1)
		}
		return units, nil
	}
	n, err := strconv.Atoi(strings.TrimPrefix(name, "utun"))
	if !strings.HasPrefix(name, "utun") || err != nil || n < 0 {
		return nil, ErrConfig
	}
	return []uint32{uint32(n) + 1}, nil
}

// dialUtun attaches a fresh socket to one utun control unit.
func dialUtun(unit uint32) (*os.File, error) {
	fd, err := syscall.Socket(syscall.AF_SYSTEM, syscall.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, err
	}
	id, err := controlID(fd)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := connectUnit(fd, id, unit); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// Non-blocking hands the fd to the runtime poller, so Close unblocks a
	// reader instead of leaving it stuck in the kernel.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), fmt.Sprintf("utun%d", unit-1)), nil
}

func controlID(fd int) (uint32, error) {
	info := ctlInfo{}
	copy(info.name[:], utunControlName)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ctliocginfo, uintptr(unsafe.Pointer(&info))); errno != 0 {
		return 0, errno
	}
	return info.id, nil
}

func connectUnit(fd int, id, unit uint32) error {
	sa := sockaddrCtl{
		length:  uint8(unsafe.Sizeof(sockaddrCtl{})),
		family:  syscall.AF_SYSTEM,
		sysaddr: afSysControl,
		id:      id,
		unit:    unit,
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(sa.length)); errno != 0 {
		return errno
	}
	return nil
}

func (d *utun) Read(pkt []byte) (int, error) {
	n, err := d.link.Read(d.rbuf)
	if err != nil {
		return 0, err
	}
	if n <= utunPrefixSize {
		return 0, ErrShortPacket
	}
	return copy(pkt, d.rbuf[utunPrefixSize:n]), nil
}

func (d *utun) Write(pkt []byte) (int, error) {
	family, err := protoFamily(pkt)
	if err != nil {
		return 0, err
	}
	if len(pkt) > d.mtu {
		return 0, ErrTooLarge
	}
	binary.BigEndian.PutUint32(d.wbuf[:utunPrefixSize], family)
	n := copy(d.wbuf[utunPrefixSize:], pkt)
	if _, err := d.link.Write(d.wbuf[:utunPrefixSize+n]); err != nil {
		return 0, err
	}
	return n, nil
}

// protoFamily validates the packet and maps it to the address family the
// kernel expects in the prefix. Parsing here also keeps malformed packets
// from reaching the kernel.
func protoFamily(pkt []byte) (uint32, error) {
	h, err := ParseIPHeader(pkt)
	if err != nil {
		return 0, err
	}
	if h.Version == 6 {
		return syscall.AF_INET6, nil
	}
	return syscall.AF_INET, nil
}

func (d *utun) Name() string { return d.name }
func (d *utun) MTU() int     { return d.mtu }
func (d *utun) Close() error { return d.link.Close() }
