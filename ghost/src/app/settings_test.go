package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// Each node gets the log key of its own app, and one with none has no key.
func TestNodeSettingsHoldTheAppsLogKey(t *testing.T) {
	secrets := t.TempDir()
	keys := filepath.Join(secrets, "host", "log-keys")
	err := os.MkdirAll(keys, 0700)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]string{"shop": "shop-key\n", "blog": "blog-key\n"} {
		err = os.WriteFile(filepath.Join(keys, name), []byte(key), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	target := deployHost{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}
	for name, want := range map[string]string{"shop": "shop-key", "blog": "blog-key", "other": ""} {
		data, err := nodeSettings(secrets, appConfig{Name: name}, target)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "node.json")
		err = os.WriteFile(path, data, 0600)
		if err != nil {
			t.Fatal(err)
		}
		node, err := settings.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if node.App != name || node.LogKey != want {
			t.Errorf("%s has key %q, want %q", node.App, node.LogKey, want)
		}
	}
}

// A host's private address reaches the node, and a bad one is refused before
// anything is sent.
func TestNodeSettingsHoldThePrivateAddress(t *testing.T) {
	secrets := t.TempDir()
	target := deployHost{Address: "203.0.113.10:44678", Private: "10.131.0.7/16"}
	data, err := nodeSettings(secrets, appConfig{Name: "shop"}, target)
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
	_, err = nodeSettings(secrets, appConfig{Name: "shop"}, target)
	if err == nil {
		t.Error("a private address with no network size was accepted")
	}
}

// The hostnames a host redirects reach the node, and an app node takes none.
func TestNodeSettingsHoldTheRedirects(t *testing.T) {
	secrets := t.TempDir()
	target := deployHost{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectFrom: []string{"www.example.com"}}
	data, err := nodeSettings(secrets, appConfig{Name: "demo"}, target)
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
	target = deployHost{Address: "10.0.0.1:44678", Ingress: true, RedirectFrom: []string{"www.example.com"}}
	_, err = nodeSettings(secrets, appConfig{Name: "demo"}, target)
	if err == nil {
		t.Error("an app node took hostnames to redirect")
	}
}
