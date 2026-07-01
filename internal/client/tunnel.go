package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/tun"
)

// Defaults for Policy. The rotation numbers follow the protocol's triggers:
// a fresh key every 2²⁰ packets or every minute, whichever comes first.
const (
	defaultKeepalive    = 20 * time.Second
	defaultRekeyAfter   = 60 * time.Second
	defaultRekeyPackets = 1 << 20
	defaultRekeyRetry   = 2 * time.Second
)

// Policy is the timing side of running a tunnel: how often to speak when
// idle, and when to rotate keys. A zero field takes the default.
type Policy struct {
	// Keepalive is the silence after which an empty frame is sent.
	Keepalive time.Duration
	// RekeyAfter is how long an epoch may live.
	RekeyAfter time.Duration
	// RekeyPackets is how many packets an epoch may carry.
	RekeyPackets uint32
	// RekeyRetry is how long to wait for EPOCH_ACCEPT before proposing again.
	RekeyRetry time.Duration
}

func (p Policy) withDefaults() Policy {
	if p.Keepalive <= 0 {
		p.Keepalive = defaultKeepalive
	}
	if p.RekeyAfter <= 0 {
		p.RekeyAfter = defaultRekeyAfter
	}
	if p.RekeyPackets == 0 {
		p.RekeyPackets = defaultRekeyPackets
	}
	if p.RekeyRetry <= 0 {
		p.RekeyRetry = defaultRekeyRetry
	}
	return p
}

// Tunnel carries traffic between a TUN device and an established Conn, and
// keeps the tunnel healthy while it does: keepalives on idle, key rotation
// on time or on volume.
type Tunnel struct {
	conn   *Conn
	dev    tun.Device
	policy Policy
	log    *slog.Logger

	// spent signals that the outbound reader has burned through the
	// epoch's packet budget.
	spent chan struct{}
}

// NewTunnel wires an established connection to a device. A nil logger falls
// back to the default.
func NewTunnel(conn *Conn, dev tun.Device, p Policy, log *slog.Logger) *Tunnel {
	if log == nil {
		log = slog.Default()
	}
	return &Tunnel{
		conn:   conn,
		dev:    dev,
		policy: p.withDefaults(),
		log:    log,
		spent:  make(chan struct{}, 1),
	}
}

// Run carries traffic until ctx is cancelled or a reader fails, returning
// nil on an orderly stop. It takes ownership of the connection and the
// device: closing them is what releases the readers, so both are closed on
// return.
func (t *Tunnel) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	failed := make(chan error, 2) // buffered: a reader never blocks on exit
	go t.readDevice(ctx, failed)
	go t.readTunnel(ctx, failed)

	defer t.dev.Close()
	defer t.conn.Close()

	keepalive := time.NewTicker(t.policy.Keepalive)
	defer keepalive.Stop()
	rekey := time.NewTicker(t.policy.RekeyAfter)
	defer rekey.Stop()
	retry := time.NewTicker(t.policy.RekeyRetry)
	defer retry.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-keepalive.C:
			if err := t.conn.Keepalive(); err != nil {
				t.log.Debug("keepalive", "err", err)
			}
		case <-rekey.C:
			t.rekey()
		case <-t.spent:
			t.rekey()
		case <-retry.C:
			if t.conn.RekeyPending() {
				t.resendProposal()
			}
		}
	}
}

// readDevice carries inner packets from the kernel into the tunnel.
func (t *Tunnel) readDevice(ctx context.Context, failed chan<- error) {
	buf := make([]byte, t.dev.MTU())
	for {
		size, err := t.dev.Read(buf)
		if err != nil {
			failed <- shutdownErr(ctx, err)
			return
		}
		if err := t.conn.Send(buf[:size]); err != nil {
			t.log.Debug("send", "err", err)
			continue
		}
		if t.conn.SentPackets() >= t.policy.RekeyPackets {
			select {
			case t.spent <- struct{}{}:
			default: // a rotation is already being considered
			}
		}
	}
}

// readTunnel carries inner packets from the tunnel out to the kernel.
func (t *Tunnel) readTunnel(ctx context.Context, failed chan<- error) {
	buf := make([]byte, maxPacketSize)
	for {
		data, err := t.conn.Recv(buf)
		if err != nil {
			failed <- shutdownErr(ctx, err)
			return
		}
		for _, pkt := range data {
			if _, err := t.dev.Write(pkt); err != nil {
				t.log.Debug("tun write", "err", err)
			}
		}
	}
}

// rekey leaves an outstanding proposal to the retry timer.
func (t *Tunnel) rekey() {
	if t.conn.RekeyPending() {
		return
	}
	if err := t.conn.Rekey(); err != nil {
		t.log.Debug("rekey", "err", err)
	}
}

func (t *Tunnel) resendProposal() {
	if err := t.conn.ResendProposal(); err != nil {
		t.log.Debug("resend proposal", "err", err)
	}
}

// shutdownErr filters out the errors that are just the stop we asked for.
func shutdownErr(ctx context.Context, err error) error {
	if ctx.Err() != nil ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
