package dataplane

import (
	"fmt"
	"io"
	"sync/atomic"
)

type DropReason int

const (
	DropSpoofed   DropReason = iota // inner source not routed to the sender
	DropNoRoute                     // no peer owns the destination
	DropNoSession                   // the owner has not handshaken yet
	dropReasons
)

var dropNames = [dropReasons]string{"spoofed", "no_route", "no_session"}

// Stats is written by the forwarder only and read from anywhere.
type Stats struct {
	Peers, Pending     atomic.Int64
	RxPackets, RxBytes atomic.Uint64 // off the wire
	TxPackets, TxBytes atomic.Uint64 // onto the wire
	Delivered          atomic.Uint64 // inner packets written to the device
	dropped            [dropReasons]atomic.Uint64
}

func (s *Stats) Dropped(r DropReason) *atomic.Uint64 { return &s.dropped[r] }

func (s *Stats) WriteMetrics(w io.Writer) error {
	ew := &errWriter{w: w}
	gauge := func(name string, v int64) {
		ew.printf("# TYPE %s gauge\n%s %d\n", name, name, v)
	}
	counter := func(name string, v uint64) {
		ew.printf("# TYPE %s counter\n%s %d\n", name, name, v)
	}
	gauge("gran_peers", s.Peers.Load())
	gauge("gran_pending_handshakes", s.Pending.Load())
	counter("gran_wire_rx_packets_total", s.RxPackets.Load())
	counter("gran_wire_rx_bytes_total", s.RxBytes.Load())
	counter("gran_wire_tx_packets_total", s.TxPackets.Load())
	counter("gran_wire_tx_bytes_total", s.TxBytes.Load())
	counter("gran_delivered_packets_total", s.Delivered.Load())
	ew.printf("# TYPE gran_dropped_packets_total counter\n")
	for r, name := range dropNames {
		ew.printf("gran_dropped_packets_total{reason=%q} %d\n", name, s.dropped[r].Load())
	}
	return ew.err
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}
