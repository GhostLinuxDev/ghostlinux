package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

func testChecker(t *testing.T) *checker {
	t.Helper()
	temp := t.TempDir()
	c := &checker{
		secrets: filepath.Join(temp, "secrets"),
		app:     service{name: "app", dir: filepath.Join(temp, "app")},
		nonce:   "test",
	}
	c.appA = &node{name: "app-a", service: &c.app, deployPort: 1001}
	c.appB = &node{name: "app-b", service: &c.app, deployPort: 1002}
	err := os.MkdirAll(filepath.Join(c.app.dir, "secrets"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type ghostConfig struct {
	Name    string                    `json:"name"`
	Hosts   map[string]map[string]any `json:"hosts"`
	Secrets string                    `json:"secrets"`
}

func readConfig(t *testing.T, s service) ghostConfig {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, "secrets", "ghost.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed ghostConfig
	err = json.Unmarshal(data, &parsed)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestConfigureNamesOnlyTheCheckNodes(t *testing.T) {
	c := testChecker(t)
	err := c.configure(&c.app)
	if err != nil {
		t.Fatal(err)
	}

	app := readConfig(t, c.app)
	if app.Name != "app" || len(app.Hosts) != 2 || app.Secrets != c.secrets {
		t.Fatalf("unexpected app config: %+v", app)
	}
	for name, port := range map[string]string{"app-a": "1001", "app-b": "1002"} {
		host := app.Hosts[name]
		if host["address"] != "127.0.0.1:"+port || host["name"] != name || host["https"] != qemu.Host {
			t.Fatalf("unexpected host entry for %s: %+v", name, host)
		}
	}
}

func TestBuildsDiffer(t *testing.T) {
	c := testChecker(t)
	read := func() string {
		err := c.configure(&c.app)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(c.app.dir, "Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	first := read()
	c.app.build++
	if second := read(); second == first || !strings.Contains(second, "test-1") {
		t.Fatalf("the second build's Makefile is %q", second)
	}
}
