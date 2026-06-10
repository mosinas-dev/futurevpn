// Command gran-keygen generates a long-term identity bundle for ГРАНЬ/1:
// Ed25519 signing keypair + ML-KEM-768 KEM keypair. Output: YAML on stdout.
package main

import (
	"log/slog"
	"os"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	slog.Info("gran-keygen: scaffold, no functionality yet")
}
