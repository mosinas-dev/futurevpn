// Command gran-client launches the ГРАНЬ/1 tunnel client on macOS or Windows.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/mosinas-dev/futurevpn/internal/client"
	"github.com/mosinas-dev/futurevpn/internal/config"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

func main() {
	cfgPath := flag.String("config", "gran-client.yaml", "path to the client config")
	debug := flag.Bool("debug", false, "log dropped packets and other per-packet detail")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, *cfgPath, log); err != nil {
		log.Error("gran-client", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfgPath string, log *slog.Logger) error {
	cfg, err := config.LoadClientConfig(cfgPath)
	if err != nil {
		return err
	}
	id, err := cfg.Keypair()
	if err != nil {
		return err
	}
	serverPub, err := cfg.ServerPublicKey()
	if err != nil {
		return err
	}
	server, err := resolveServer(cfg.Server.Address)
	if err != nil {
		return err
	}

	// An ephemeral local port: the server learns our address from the
	// handshake and follows it if it changes.
	sock, err := rawudp.Listen(netip.AddrPort{})
	if err != nil {
		return fmt.Errorf("open socket: %w", err)
	}
	conn, err := client.Dial(sock, server, id, serverPub)
	if err != nil {
		sock.Close()
		return fmt.Errorf("dial %s: %w", server, err)
	}

	dev, err := tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: cfg.Tunnel.MTU})
	if err != nil {
		conn.Close()
		return fmt.Errorf("open tun: %w", err)
	}
	link, err := cfg.Tunnel.Link(dev.Name())
	if err != nil {
		conn.Close()
		dev.Close()
		return err
	}
	if err := tun.Configure(link); err != nil {
		conn.Close()
		dev.Close()
		return err
	}

	log.Info("gran-client up",
		"server", server,
		"device", dev.Name(),
		"address", link.Address,
		"routes", len(link.Routes))

	// The tunnel owns the connection and the device from here on, closing
	// both when it stops.
	return client.NewTunnel(conn, dev, client.Policy{}, log).Run(ctx)
}

// resolveServer turns the configured host:port into an address to dial.
// A name is resolved once, at startup: a server that moves is followed by
// roaming, not by re-resolving.
func resolveServer(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return netip.AddrPort{}, fmt.Errorf("server %q: port is required", s)
		}
		return ap, nil
	}
	ua, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("server %q: %w", s, err)
	}
	ap := ua.AddrPort()
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("server %q: no usable address", s)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}
