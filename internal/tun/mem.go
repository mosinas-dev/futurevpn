package tun

import (
	"net"
	"sync"
)

// memQueueDepth is how many packets one direction buffers before a writer
// has to wait, mirroring a device queue rather than an infinite pipe.
const memQueueDepth = 64

// Mem is an in-memory Device. A pair of them stands in for a kernel
// interface: what one side writes, the other reads. It exists so the
// forwarding loops can be driven end to end without root or a real device.
type Mem struct {
	name string
	mtu  int
	rx   <-chan []byte
	tx   chan<- []byte
	pair *memPair
}

// memPair is the shared lifetime of both ends: closing either tears the
// pair down, so a blocked reader on the far side is released too.
type memPair struct {
	done chan struct{}
	once sync.Once
}

func (p *memPair) shutdown() { p.once.Do(func() { close(p.done) }) }

var _ Device = (*Mem)(nil)

// Pair returns two devices wired to each other, both reporting name and mtu.
func Pair(name string, mtu int) (*Mem, *Mem) {
	ab := make(chan []byte, memQueueDepth)
	ba := make(chan []byte, memQueueDepth)
	p := &memPair{done: make(chan struct{})}
	a := &Mem{name: name, mtu: mtu, rx: ba, tx: ab, pair: p}
	b := &Mem{name: name, mtu: mtu, rx: ab, tx: ba, pair: p}
	return a, b
}

// Read returns the next packet written by the other end.
func (d *Mem) Read(pkt []byte) (int, error) {
	select {
	case p := <-d.rx:
		return copy(pkt, p), nil
	case <-d.pair.done:
		return 0, net.ErrClosed
	}
}

// Write hands one packet to the other end, holding the device contract:
// valid IP, within MTU.
func (d *Mem) Write(pkt []byte) (int, error) {
	if _, err := ParseIPHeader(pkt); err != nil {
		return 0, err
	}
	if len(pkt) > d.mtu {
		return 0, ErrTooLarge
	}
	return d.WriteRaw(pkt)
}

// WriteRaw skips the contract checks, so a test can push through whatever a
// misbehaving kernel might.
func (d *Mem) WriteRaw(pkt []byte) (int, error) {
	cp := append([]byte(nil), pkt...)
	select {
	case d.tx <- cp:
		return len(pkt), nil
	case <-d.pair.done:
		return 0, net.ErrClosed
	}
}

func (d *Mem) Name() string { return d.name }
func (d *Mem) MTU() int     { return d.mtu }

// Close tears down both ends.
func (d *Mem) Close() error { d.pair.shutdown(); return nil }
