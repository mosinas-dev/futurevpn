package config_test

import (
	"strings"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
)

func TestServerConfig_PoWDefaults(t *testing.T) {
	y, _ := validServerYAML(t)
	c, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatal(err)
	}
	if c.PoW.Difficulty != config.DefaultPoWDifficulty || c.PoW.PendingLimit != config.DefaultPendingLimit {
		t.Fatalf("pow = %+v, want defaults", c.PoW)
	}
}

func TestServerConfig_PoWOverride(t *testing.T) {
	y, _ := validServerYAML(t)
	y = append(y, "pow:\n  difficulty: 20\n  pending_limit: 256\n"...)
	c, err := config.ParseServerConfig(y)
	if err != nil {
		t.Fatal(err)
	}
	if c.PoW.Difficulty != 20 || c.PoW.PendingLimit != 256 {
		t.Fatalf("pow = %+v", c.PoW)
	}
}

func TestServerConfig_PoWOutOfRange(t *testing.T) {
	for _, tail := range []string{
		"pow:\n  difficulty: 4\n",
		"pow:\n  difficulty: 23\n",
		"pow:\n  pending_limit: -1\n",
	} {
		y, _ := validServerYAML(t)
		_, err := config.ParseServerConfig(append(y, tail...))
		if err == nil || !strings.Contains(err.Error(), "pow.") {
			t.Errorf("%q: err = %v, want a pow error", tail, err)
		}
	}
}
