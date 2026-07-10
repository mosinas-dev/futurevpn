// Command gran-client launches the ГРАНЬ/1 tunnel client on macOS or Windows.
package main

import (
	"context"
	"crypto/ed25519"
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
	"github.com/mosinas-dev/futurevpn/internal/crypto"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

// Set by the build: -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cfgPath := flag.String("config", "gran-client.yaml", "path to the client config")
	debug := flag.Bool("debug", false, "log dropped packets and other per-packet detail")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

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

	dial := dialer(server, id, serverPub)
	conn, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("dial %s: %w", server, err)
	}

	mtu := tunnelMTU(cfg.Tunnel.MTU, server.Addr(), tun.PathMTU, log)
	dev, err := tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: mtu})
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
	link.MTU = mtu
	link.Bypass = server.Addr()
	undo, err := tun.Configure(link)
	if err != nil {
		conn.Close()
		dev.Close()
		return err
	}
	defer func() {
		if err := undo(); err != nil {
			log.Error("restore network settings", "err", err)
		}
	}()

	if fullTunnel(link.Routes) && len(link.DNS) == 0 {
		log.Warn("all traffic goes through the tunnel but tunnel.dns is empty: a resolver on the local network is still reached directly")
	}
	log.Info("gran-client up",
		"server", server,
		"device", dev.Name(),
		"address", link.Address,
		"routes", len(link.Routes),
		"dns", len(link.DNS))

	// The tunnel owns the connection and the device from here on, closing
	// both when it stops.
	tunnel := client.NewTunnel(conn, dev, client.Policy{}, log)
	tunnel.SetRedial(dial)
	return tunnel.Run(ctx)
}

// tunnelMTU lowers the configured MTU when the way to the server is
// narrower, for example through another VPN.
func tunnelMTU(configured int, server netip.Addr, path func(netip.Addr) (string, int, error), log *slog.Logger) int {
	iface, outer, err := path(server)
	if err != nil {
		log.Debug("path mtu unknown, keeping the configured one", "err", err)
		return configured
	}
	mtu := client.InnerMTU(configured, outer, server)
	if mtu < configured {
		log.Info("tunnel mtu lowered to fit the path", "via", iface, "path_mtu", outer, "mtu", mtu)
	}
	return mtu
}

func fullTunnel(routes []netip.Prefix) bool {
	for _, r := range routes {
		if r.Bits() == 0 {
			return true
		}
	}
	return false
}

// dialer handshakes over a fresh socket each time. An ephemeral local port:
// the server learns our address from the handshake and follows it if it
// changes.
func dialer(server netip.AddrPort, id crypto.SignKeypair, serverPub ed25519.PublicKey) client.Dialer {
	return func(ctx context.Context) (*client.Conn, error) {
		sock, err := rawudp.Listen(netip.AddrPort{})
		if err != nil {
			return nil, fmt.Errorf("open socket: %w", err)
		}
		// Closing the socket is the only way to cut a handshake short.
		stop := context.AfterFunc(ctx, func() { sock.Close() })
		conn, err := client.Dial(sock, server, id, serverPub)
		stop()
		if err != nil {
			sock.Close()
			return nil, err
		}
		return conn, nil
	}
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
