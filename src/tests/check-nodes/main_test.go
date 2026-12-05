package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	Name        string                    `json:"name"`
	Hosts       map[string]map[string]any `json:"hosts"`
	DefaultHost string                    `json:"default_host"`
	Secrets     string                    `json:"secrets"`
	Build       map[string]string         `json:"build"`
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
	if app.Name != "app" || len(app.Hosts) != 2 || app.DefaultHost != "" || app.Secrets != c.secrets {
		t.Fatalf("unexpected app config: %+v", app)
	}
	for name, port := range map[string]string{"app-a": "1001", "app-b": "1002"} {
		host := app.Hosts[name]
		if host["address"] != "127.0.0.1:"+port || host["ingress"] != true || host["name"] != name {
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
		return readConfig(t, c.app).Build["ldflags"]
	}
	first := read()
	c.app.build++
	if second := read(); second == first || !strings.Contains(second, "test-1") {
		t.Fatalf("the second build's flags are %q", second)
	}
}

func TestCopySourceKeepsFolders(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	for name, data := range map[string]string{"main.go": "package main", "main_test.go": "package main", "db/migrate/1.sql": "CREATE"} {
		path := filepath.Join(from, name)
		err := os.MkdirAll(filepath.Dir(path), 0755)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(path, []byte(data), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := copySource(to, from, "db/migrate/1.sql")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"main.go": true, "db/migrate/1.sql": true, "main_test.go": false, "secrets": true} {
		_, err := os.Stat(filepath.Join(to, name))
		if (err == nil) != want {
			t.Fatalf("%s copied: %v, want %v", name, err == nil, want)
		}
	}
}
