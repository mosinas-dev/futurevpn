// Command gran-server launches the ГРАНЬ/1 tunnel server on Linux.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"github.com/mosinas-dev/futurevpn/internal/pow"
	"github.com/mosinas-dev/futurevpn/internal/server/control"
	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
	"github.com/mosinas-dev/futurevpn/internal/server/nat"
	"github.com/mosinas-dev/futurevpn/internal/transport/rawudp"
	"github.com/mosinas-dev/futurevpn/internal/tun"
)

// Set by the build: -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cfgPath := flag.String("config", "/etc/gran/server.yaml", "path to the server config")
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
		log.Error("gran-server", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfgPath string, log *slog.Logger) error {
	// Caught from the start: an early SIGHUP would otherwise kill the server before undo runs.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	id, err := cfg.Keypair()
	if err != nil {
		return err
	}
	authorized, err := cfg.Authorizer()
	if err != nil {
		return err
	}
	routes, err := routeTable(cfg)
	if err != nil {
		return err
	}
	bind, err := listenAddr(cfg.Listen)
	if err != nil {
		return err
	}

	dev, err := tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: cfg.Tunnel.MTU})
	if err != nil {
		return fmt.Errorf("open tun: %w", err)
	}
	link, err := cfg.Tunnel.Link(dev.Name())
	if err != nil {
		dev.Close()
		return err
	}
	undo, err := tun.Configure(link)
	if err != nil {
		dev.Close()
		return err
	}
	defer func() {
		if err := undo(); err != nil {
			log.Error("restore network settings", "err", err)
		}
	}()
	var masqueraded []netip.Prefix
	if cfg.NAT.Enable {
		masqueraded, err = natSources(link.Address, cfg)
		if err != nil {
			dev.Close()
			return err
		}
		undoNAT, err := nat.Enable(nat.Config{Sources: masqueraded, Egress: cfg.NAT.Egress})
		if err != nil {
			dev.Close()
			return err
		}
		defer func() {
			if err := undoNAT(); err != nil {
				log.Error("remove nat", "err", err)
			}
		}()
	}

	conn, err := rawudp.Listen(bind)
	if err != nil {
		dev.Close()
		return fmt.Errorf("listen %s: %w", bind, err)
	}

	engine := control.NewEngine(id, authorized, time.Now)
	guard, err := pow.NewGuard(uint8(cfg.PoW.Difficulty))
	if err != nil {
		conn.Close()
		dev.Close()
		return err
	}
	engine.SetGuard(guard, cfg.PoW.PendingLimit)

	log.Info("gran-server up",
		"listen", bind,
		"device", dev.Name(),
		"address", link.Address,
		"peers", len(cfg.Peers),
		"nat", cfg.NAT.Enable)

	node := dataplane.NewNode(conn, dev, engine, routes, log)
	if addr := cfg.Metrics.Listen; addr != "" {
		srv, bound, err := serveMetrics(addr, node.Stats())
		if err != nil {
			conn.Close()
			dev.Close()
			return fmt.Errorf("metrics: %w", err)
		}
		defer srv.Close()
		if !loopback(addr) {
			log.Warn("metrics are served beyond loopback", "listen", bound)
		}
		log.Info("metrics", "listen", bound)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go watchReload(ctx, hup, cfgPath, cfg, masqueraded, node, log)

	// The node owns the socket and the device from here on, closing both
	// when it stops.
	return node.Run(ctx)
}

func natSources(tunnel netip.Prefix, cfg *config.ServerConfig) ([]netip.Prefix, error) {
	peers, err := cfg.PeerRoutes()
	if err != nil {
		return nil, err
	}
	out := []netip.Prefix{tunnel.Masked()}
	for _, p := range peers {
		out = append(out, p.Prefix)
	}
	return out, nil
}

// routeTable loads every configured peer into the routing table, refusing
// to start if two peers claim the same inner addresses.
func routeTable(cfg *config.ServerConfig) (*dataplane.Table, error) {
	peers, err := cfg.PeerRoutes()
	if err != nil {
		return nil, err
	}
	table := dataplane.NewTable()
	for _, p := range peers {
		if err := table.Add(p.Public, p.Prefix); err != nil {
			return nil, fmt.Errorf("peer route %s: %w", p.Prefix, err)
		}
	}
	return table, nil
}

// listenAddr parses the bind address. A server binds a literal address, so
// nothing is resolved here.
func listenAddr(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("listen %q: %w", s, err)
	}
	return ap, nil
}
