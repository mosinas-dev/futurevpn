// Command gran-server launches the ГРАНЬ/1 tunnel server on Linux.
package main

import (
	"log/slog"
	"os"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	slog.Info("gran-server: scaffold, no functionality yet")
}
