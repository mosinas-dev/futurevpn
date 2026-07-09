.PHONY: all build build-client build-server build-keygen test bench fuzz lint vet clean

BIN := bin
PKG := ./...
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOBUILD := go build -trimpath -ldflags "$(LDFLAGS)"

all: test build

build: build-client build-server build-keygen

build-client:
	GOOS=darwin  GOARCH=amd64 $(GOBUILD) -o $(BIN)/gran-client-darwin-amd64        ./cmd/gran-client
	GOOS=darwin  GOARCH=arm64 $(GOBUILD) -o $(BIN)/gran-client-darwin-arm64        ./cmd/gran-client
	GOOS=windows GOARCH=amd64 $(GOBUILD) -o $(BIN)/gran-client-windows-amd64.exe   ./cmd/gran-client

build-server:
	GOOS=linux   GOARCH=amd64 $(GOBUILD) -o $(BIN)/gran-server-linux-amd64         ./cmd/gran-server
	GOOS=linux   GOARCH=arm64 $(GOBUILD) -o $(BIN)/gran-server-linux-arm64         ./cmd/gran-server

build-keygen:
	$(GOBUILD) -o $(BIN)/gran-keygen ./cmd/gran-keygen

test:
	go test -race -count=1 $(PKG)

bench:
	go test -bench=. -benchmem -run=^$$ $(PKG)

fuzz:
	@echo "Use: go test -fuzz=FuzzName -fuzztime=30s ./internal/<pkg>"

lint: vet

vet:
	go vet $(PKG)

clean:
	rm -rf $(BIN)
