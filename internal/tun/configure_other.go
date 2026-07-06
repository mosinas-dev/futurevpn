//go:build !darwin && !linux

package tun

import (
	"errors"
	"net/netip"
)

var errNoNexthop = errors.New("tun: route lookup is not supported here")

// linkCommands has no rendering for platforms without a backend.
func linkCommands(Link) ([][]string, error) { return nil, ErrUnsupported }

func nexthopQuery(netip.Addr) command      { return command{} }
func parseNexthop(string) (nexthop, error) { return nexthop{}, errNoNexthop }
func bypassDelete(netip.Addr) []string     { return nil }
func bypassStep(netip.Addr, nexthop) step  { return step{} }
func dnsStep(Link) (step, error)           { return step{}, ErrUnsupported }

func verifyDNS(netip.Addr) error { return nil }
