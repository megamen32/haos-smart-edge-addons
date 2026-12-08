package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The addon Docker context and the standalone systemd build both need a
// self-contained Go module. Exact source parity is the capability contract;
// all implementation changes belong in the addon tree and are mirrored here.
func TestStandaloneResolverSourceMatchesAddon(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		addon := filepath.Join(root, "deploy/haos/transparent-smart-edge-addon/smartdns")
		standalone := filepath.Join(root, "scripts/smartdns-go")
		if _, err = os.Stat(filepath.Join(addon, "go.mod")); err == nil {
			entries, err := os.ReadDir(addon)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				name := entry.Name()
				if name != "go.mod" && (!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go")) {
					continue
				}
				left, err := os.ReadFile(filepath.Join(addon, name))
				if err != nil {
					t.Fatal(err)
				}
				right, err := os.ReadFile(filepath.Join(standalone, name))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(left, right) {
					t.Errorf("standalone resolver drift: %s", name)
				}
			}
			return
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Skip("standalone exported build context: counterpart repository is unavailable")
		}
		root = parent
	}
}
