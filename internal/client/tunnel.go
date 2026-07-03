package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/tun"
)

// Defaults for Policy. The rotation numbers follow the protocol's triggers:
// a fresh key every 2²⁰ packets or every minute, whichever comes first.
const (
	defaultKeepalive    = 20 * time.Second
	defaultDeadAfter    = 60 * time.Second
	defaultRekeyAfter   = 60 * time.Second
	defaultRekeyPackets = 1 << 20
	defaultRekeyRetry   = 2 * time.Second

	// minProbes is how many unanswered probes it takes to declare a server dead.
	minProbes = 3

	redialBackoffMax = 30 * time.Second
)

// ErrSessionDead means the server stopped answering and no redial is set.
var ErrSessionDead = errors.New("client: server stopped answering")

// Policy is the timing side of running a tunnel: how often to speak when
// idle, when to give up on a silent server, and when to rotate keys. A zero
// field takes the default.
type Policy struct {
	// Keepalive is how often the server is pinged, which also holds the
	// NAT mapping open.
	Keepalive time.Duration
	// DeadAfter is how long the server may stay silent before the session
	// is considered lost. It is never shorter than three keepalives.
	DeadAfter time.Duration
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
	if p.DeadAfter <= 0 {
		p.DeadAfter = defaultDeadAfter
	}
	p.DeadAfter = max(p.DeadAfter, minProbes*p.Keepalive)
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

// Dialer establishes a fresh session to the server. It must give up when
// ctx is cancelled.
type Dialer func(ctx context.Context) (*Conn, error)

// Tunnel carries traffic between a TUN device and an established Conn, and
// keeps the tunnel healthy while it does: keepalives on idle, key rotation
// on time or on volume, and a new session when the server stops answering.
type Tunnel struct {
	conn   atomic.Pointer[Conn]
	dev    tun.Device
	policy Policy
	log    *slog.Logger
	redial Dialer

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
	t := &Tunnel{
		dev:    dev,
		policy: p.withDefaults(),
		log:    log,
		spent:  make(chan struct{}, 1),
	}
	t.conn.Store(conn)
	return t
}

// SetRedial makes the tunnel replace a dead session through d instead of
// stopping with ErrSessionDead. Call it before Run.
func (t *Tunnel) SetRedial(d Dialer) { t.redial = d }

// Run carries traffic until ctx is cancelled or a reader fails, returning
// nil on an orderly stop. It takes ownership of the connection and the
// device: closing them is what releases the readers, so both are closed on
// return. The device stays open across reconnects, so routes do not flap.
func (t *Tunnel) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	devFailed := make(chan error, 1) // buffered: a reader never blocks on exit
	go t.readDevice(ctx, devFailed)

	defer t.dev.Close()
	defer func() { t.conn.Load().Close() }()

	sessFailed := t.watch(ctx, t.conn.Load())

	keepalive := time.NewTicker(t.policy.Keepalive)
	defer keepalive.Stop()
	rekey := time.NewTicker(t.policy.RekeyAfter)
	defer rekey.Stop()
	retry := time.NewTicker(t.policy.RekeyRetry)
	defer retry.Stop()

	for {
		select {
		case <-ctx.Done():
			if err := t.conn.Load().SendClose(); err != nil {
				t.log.Debug("close", "err", err)
			}
			return nil
		case err := <-devFailed:
			return err
		case err := <-sessFailed:
			return err
		case <-keepalive.C:
			if t.probe() {
				continue
			}
			conn, err := t.reconnect(ctx)
			if err != nil || conn == nil {
				return err
			}
			sessFailed = t.watch(ctx, conn)
		case <-rekey.C:
			t.rekey()
		case <-t.spent:
			t.rekey()
		case <-retry.C:
			if t.conn.Load().RekeyPending() {
				t.resendProposal()
			}
		}
	}
}

// watch starts the inbound reader for one session. Its channel is dropped
// when the session is replaced, so closing the old one is not a failure.
func (t *Tunnel) watch(ctx context.Context, conn *Conn) <-chan error {
	failed := make(chan error, 1)
	go t.readTunnel(ctx, conn, failed)
	return failed
}

// probe keeps the path open and reports whether the server still answers.
// It pings rather than sends KEEPALIVE, since only PING draws a reply.
func (t *Tunnel) probe() bool {
	conn := t.conn.Load()
	if time.Since(conn.Heard()) >= t.policy.DeadAfter {
		return false
	}
	if err := conn.Ping(); err != nil {
		t.log.Debug("keepalive", "err", err)
	}
	return true
}

// reconnect drops the dead session and dials until a new one is up. It
// returns a nil Conn and a nil error when ctx ends first.
func (t *Tunnel) reconnect(ctx context.Context) (*Conn, error) {
	t.conn.Load().Close()
	if t.redial == nil {
		return nil, ErrSessionDead
	}
	t.log.Info("server stopped answering, reconnecting")

	var backoff time.Duration
	for {
		if backoff > 0 {
			select {
			case <-ctx.Done():
				return nil, nil
			case <-time.After(backoff):
			}
		}
		conn, err := t.redial(ctx)
		if ctx.Err() != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, nil
		}
		if err == nil {
			t.conn.Store(conn)
			t.log.Info("reconnected")
			return conn, nil
		}
		t.log.Debug("redial", "err", err)
		backoff = min(max(2*backoff, time.Second), redialBackoffMax)
	}
}

// readDevice carries inner packets from the kernel into the tunnel. While
// the session is being replaced they are lost, as on any broken link.
func (t *Tunnel) readDevice(ctx context.Context, failed chan<- error) {
	buf := make([]byte, t.dev.MTU())
	for {
		size, err := t.dev.Read(buf)
		if err != nil {
			failed <- shutdownErr(ctx, err)
			return
		}
		conn := t.conn.Load()
		if err := conn.Send(buf[:size]); err != nil {
			t.log.Debug("send", "err", err)
			continue
		}
		if conn.SentPackets() >= t.policy.RekeyPackets {
			select {
			case t.spent <- struct{}{}:
			default: // a rotation is already being considered
			}
		}
	}
}

// readTunnel carries inner packets from one session out to the kernel.
func (t *Tunnel) readTunnel(ctx context.Context, conn *Conn, failed chan<- error) {
	buf := make([]byte, maxPacketSize)
	for {
		data, err := conn.Recv(buf)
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
	conn := t.conn.Load()
	if conn.RekeyPending() {
		return
	}
	if err := conn.Rekey(); err != nil {
		t.log.Debug("rekey", "err", err)
	}
}

func (t *Tunnel) resendProposal() {
	if err := t.conn.Load().ResendProposal(); err != nil {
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
