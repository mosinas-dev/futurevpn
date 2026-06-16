package main

import (
	"bytes"
	"testing"

	"github.com/mosinas-dev/futurevpn/internal/config"
	"gopkg.in/yaml.v3"
)

func TestWriteIdentity_ProducesLoadableIdentity(t *testing.T) {
	var buf bytes.Buffer
	if err := writeIdentity(&buf); err != nil {
		t.Fatal(err)
	}
	var id config.Identity
	if err := yaml.Unmarshal(buf.Bytes(), &id); err != nil {
		t.Fatalf("output is not valid YAML identity: %v", err)
	}
	if _, err := id.Keypair(); err != nil {
		t.Fatalf("generated identity is not loadable: %v", err)
	}
}

func TestWriteIdentity_Unique(t *testing.T) {
	var a, b bytes.Buffer
	if err := writeIdentity(&a); err != nil {
		t.Fatal(err)
	}
	if err := writeIdentity(&b); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("two keygen runs produced identical output")
	}
}
