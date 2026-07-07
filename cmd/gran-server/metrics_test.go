package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/server/dataplane"
)

func TestServeMetrics(t *testing.T) {
	var st dataplane.Stats
	st.Peers.Store(3)
	srv, addr, err := serveMetrics("127.0.0.1:0", &st)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resp, err := http.Get("http://" + addr.String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "gran_peers 3\n") {
		t.Fatalf("status %d body:\n%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}

	other, err := http.Get("http://" + addr.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	other.Body.Close()
	if other.StatusCode != http.StatusNotFound {
		t.Fatalf("/ status %d, want 404", other.StatusCode)
	}
}

func TestServeMetrics_BindFailure(t *testing.T) {
	var st dataplane.Stats
	srv, addr, err := serveMetrics("127.0.0.1:0", &st)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if _, _, err := serveMetrics(addr.String(), &st); err == nil {
		t.Fatal("second bind on the same port succeeded")
	}
}
