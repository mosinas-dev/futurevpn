package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"slices"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"github.com/mosinas-dev/futurevpn/internal/handshake"
	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
)

type peerSet struct {
	routes     *dataplane.Table
	authorized handshake.Authorizer
	count      int
}

// masqueraded is nil when NAT is off.
func loadPeers(path string, running *config.ServerConfig, masqueraded []netip.Prefix) (peerSet, []string, error) {
	next, err := config.LoadServerConfig(path)
	if err != nil {
		return peerSet{}, nil, err
	}
	routes, err := routeTable(next)
	if err != nil {
		return peerSet{}, nil, err
	}
	authorized, err := next.Authorizer()
	if err != nil {
		return peerSet{}, nil, err
	}
	warnings := restartOnly(running, next)
	if masqueraded != nil {
		peers, err := next.PeerRoutes()
		if err != nil {
			return peerSet{}, nil, err
		}
		for _, p := range peers {
			if !slices.ContainsFunc(masqueraded, func(m netip.Prefix) bool { return m.Overlaps(p.Prefix) && m.Bits() <= p.Prefix.Bits() }) {
				warnings = append(warnings, fmt.Sprintf("peer %s is not masqueraded until restart", p.Prefix))
			}
		}
	}
	return peerSet{routes: routes, authorized: authorized, count: len(next.Peers)}, warnings, nil
}

func restartOnly(running, next *config.ServerConfig) []string {
	fields := []struct {
		name      string
		was, will any
	}{
		{"listen", running.Listen, next.Listen},
		{"identity", running.Identity, next.Identity},
		{"tunnel", running.Tunnel, next.Tunnel},
		{"nat", running.NAT, next.NAT},
		{"pow", running.PoW, next.PoW},
		{"metrics", running.Metrics, next.Metrics},
	}
	var out []string
	for _, f := range fields {
		if !reflect.DeepEqual(f.was, f.will) {
			out = append(out, f.name+" changed: takes effect after restart")
		}
	}
	return out
}

func watchReload(ctx context.Context, hup <-chan os.Signal, path string, running *config.ServerConfig, masqueraded []netip.Prefix, node *dataplane.Node, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		set, warnings, err := loadPeers(path, running, masqueraded)
		if err != nil {
			log.Error("reload: keeping the running peers", "err", err)
			continue
		}
		for _, w := range warnings {
			log.Warn("reload: " + w)
		}
		retired, err := node.Update(ctx, set.routes, set.authorized)
		if err != nil {
			return
		}
		log.Info("peers reloaded", "peers", set.count, "retired", retired)
	}
}
