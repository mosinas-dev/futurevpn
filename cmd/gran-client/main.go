// Command gran-client launches the ГРАНЬ/1 tunnel client on macOS or Windows.
package main

import (
	"log/slog"
	"os"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	slog.Info("gran-client: scaffold, no functionality yet")
}
