package config_test

import (
	"strings"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
)

func TestTunnel_LinkCarriesDNS(t *testing.T) {
	y := string(validClientYAML(t)) + "  dns:\n    - \"1.1.1.1\"\n    - \"2606:4700:4700::1111\"\n"
	cfg, err := config.ParseClientConfig([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	link, err := cfg.Tunnel.Link("utun4")
	if err != nil {
		t.Fatal(err)
	}
	if len(link.DNS) != 2 || link.DNS[0].String() != "1.1.1.1" || link.DNS[1].String() != "2606:4700:4700::1111" {
		t.Fatalf("dns %v", link.DNS)
	}
}

func TestParseClientConfig_RejectsBadDNS(t *testing.T) {
	y := string(validClientYAML(t)) + "  dns:\n    - \"one.one.one.one\"\n"
	if _, err := config.ParseClientConfig([]byte(y)); err == nil {
		t.Fatal("dns given as a name accepted")
	}
}

func TestParseClientConfig_AcceptsDefaultRoute(t *testing.T) {
	y := strings.Replace(string(validClientYAML(t)), "\"10.42.0.0/24\"", "\"0.0.0.0/0\"", 1)
	if _, err := config.ParseClientConfig([]byte(y)); err != nil {
		t.Fatal(err)
	}
}

// On the server they would take over the host it runs on.
func TestParseServerConfig_RejectsClientOnlySettings(t *testing.T) {
	base, _ := validServerYAML(t)
	for name, extra := range map[string]string{
		"dns":           "  dns:\n    - \"1.1.1.1\"\n",
		"default route": "  routes:\n    - \"0.0.0.0/0\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			y := strings.Replace(string(base), "  address: \"10.42.0.1/24\"\n", "  address: \"10.42.0.1/24\"\n"+extra, 1)
			if _, err := config.ParseServerConfig([]byte(y)); err == nil {
				t.Fatalf("server config with %s accepted", name)
			}
		})
	}
}

func TestParseServerConfig_NAT(t *testing.T) {
	base, _ := validServerYAML(t)
	cfg, err := config.ParseServerConfig(append(base, []byte("nat:\n  enable: true\n  egress: \"eth0\"\n")...))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NAT.Enable || cfg.NAT.Egress != "eth0" {
		t.Fatalf("nat %+v", cfg.NAT)
	}
}

func TestParseServerConfig_NATOffByDefault(t *testing.T) {
	base, _ := validServerYAML(t)
	cfg, err := config.ParseServerConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NAT.Enable {
		t.Fatal("nat enabled without being asked for")
	}
}
