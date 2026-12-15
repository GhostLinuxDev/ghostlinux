package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// A node sends its events where gohost.env says, with its key, unless its
// host entry names another log URL. A manual host, such as a local one, takes
// no log URL from gohost.env.
func TestNodeSettingsTakeTheLogFromGohostEnv(t *testing.T) {
	secrets := t.TempDir()
	gohost := map[string]string{"LOGD_URL": "https://logs.example.com", "LOGD_KEY": "shop-key"}
	tests := []struct {
		name     string
		target   config.Host
		gohost   map[string]string
		url, key string
	}{
		{"from gohost.env", config.Host{Address: "10.0.0.1:44678"}, gohost, "https://logs.example.com", "shop-key"},
		{"the host's own URL", config.Host{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, gohost, "https://10.0.2.110", "shop-key"},
		{"a manual host", config.Host{Address: "127.0.0.1:44678", Manual: true}, gohost, "", ""},
		{"no gohost.env", config.Host{Address: "10.0.0.1:44678"}, nil, "", ""},
		{"a URL and no key", config.Host{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, nil, "https://10.0.2.110", ""},
	}
	for _, test := range tests {
		data, err := nodeSettings(secrets, config.App{Name: "shop"}, test.target, test.gohost)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		path := filepath.Join(t.TempDir(), "node.json")
		err = os.WriteFile(path, data, 0600)
		if err != nil {
			t.Fatal(err)
		}
		node, err := settings.Load(path)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if node.LogURL != test.url || node.LogKey != test.key {
			t.Errorf("%s: the node sends to %q with key %q, want %q with %q", test.name, node.LogURL, node.LogKey, test.url, test.key)
		}
	}
}

// A host's private address reaches the node, and a bad one is refused before
// anything is sent.
func TestNodeSettingsHoldThePrivateAddress(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", Private: "10.131.0.7/16"}
	data, err := nodeSettings(secrets, config.App{Name: "shop"}, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if node.Private != target.Private {
		t.Errorf("the node's private address is %q, want %q", node.Private, target.Private)
	}
	target.Private = "10.131.0.7"
	_, err = nodeSettings(secrets, config.App{Name: "shop"}, target, nil)
	if err == nil {
		t.Error("a private address with no network size was accepted")
	}
}

// The hostnames a host redirects reach the node.
func TestNodeSettingsHoldTheRedirects(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectFrom: []string{"www.example.com"}}
	data, err := nodeSettings(secrets, config.App{Name: "demo"}, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(node.RedirectFrom) != 1 || node.RedirectFrom[0] != "www.example.com" {
		t.Errorf("the node redirects %q", node.RedirectFrom)
	}
	if node.RedirectPort80 {
		t.Error("the node opens port 80 though its host did not ask")
	}
}

// A host that asks for port 80 redirects gets them.
func TestNodeSettingsHoldPort80(t *testing.T) {
	target := config.Host{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectPort80: true}
	data, err := nodeSettings(t.TempDir(), config.App{Name: "demo"}, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !node.RedirectPort80 {
		t.Error("the node keeps port 80 closed though its host asked for redirects")
	}
}

// A host's update channel and window reach the node, and a bad one stops
// ghost enrol before it sends anything.
func TestNodeSettingsHoldTheUpdates(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", UpdateChannel: "testing", UpdateWindow: "thu 02:00"}
	data, err := nodeSettings(secrets, config.App{Name: "shop"}, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if node.Channel() != "testing" || node.Window().String() != "thu 02:00" {
		t.Errorf("the node follows %s in %s", node.Channel(), node.Window())
	}
	target.UpdateChannel = "nightly"
	_, err = nodeSettings(secrets, config.App{Name: "shop"}, target, nil)
	if err == nil {
		t.Error("an unknown channel was accepted")
	}
}
