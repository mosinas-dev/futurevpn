// Command gran-keygen generates a long-term ГРАНЬ/1 Ed25519 identity and
// writes it as YAML on stdout. Keep `private` secret; share `public` with
// the peer (the server's authorized list, or the client's server entry).
package main

import (
	"io"
	"log/slog"
	"os"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"gopkg.in/yaml.v3"
)

const identityHeader = "# ГРАНЬ/1 identity. Keep `private` secret; share `public`.\n"

func main() {
	if err := writeIdentity(os.Stdout); err != nil {
		slog.Error("gran-keygen failed", "err", err)
		os.Exit(1)
	}
}

// writeIdentity generates a fresh identity and writes it as YAML to w.
func writeIdentity(w io.Writer) error {
	id, err := config.GenerateIdentity()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, identityHeader); err != nil {
		return err
	}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(id); err != nil {
		return err
	}
	return enc.Close()
}
