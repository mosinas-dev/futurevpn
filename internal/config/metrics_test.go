package config_test

import (
	"strings"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
)

func TestServerConfig_MetricsOffByDefault(t *testing.T) {
	y, _ := validServerYAML(t)
	c, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatal(err)
	}
	if c.Metrics.Listen != "" {
		t.Fatalf("metrics.listen = %q, want empty", c.Metrics.Listen)
	}
}

func TestServerConfig_MetricsListen(t *testing.T) {
	y, _ := validServerYAML(t)
	c, err := config.ParseServerConfig(append(y, "metrics:\n  listen: \"127.0.0.1:9586\"\n"...))
	if err != nil {
		t.Fatal(err)
	}
	if c.Metrics.Listen != "127.0.0.1:9586" {
		t.Fatalf("metrics.listen = %q", c.Metrics.Listen)
	}
}

func TestServerConfig_MetricsListenInvalid(t *testing.T) {
	y, _ := validServerYAML(t)
	_, err := config.ParseServerConfig(append(y, "metrics:\n  listen: \"localhost\"\n"...))
	if err == nil || !strings.Contains(err.Error(), "metrics.listen") {
		t.Fatalf("err = %v, want a metrics.listen error", err)
	}
}
