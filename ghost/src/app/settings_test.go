package app

import (
	"os"
	"path/filepath"
	"testing"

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
		target   deployHost
		gohost   map[string]string
		url, key string
	}{
		{"from gohost.env", deployHost{Address: "10.0.0.1:44678"}, gohost, "https://logs.example.com", "shop-key"},
		{"the host's own URL", deployHost{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, gohost, "https://10.0.2.110", "shop-key"},
		{"a manual host", deployHost{Address: "127.0.0.1:44678", Manual: true}, gohost, "", ""},
		{"no gohost.env", deployHost{Address: "10.0.0.1:44678"}, nil, "", ""},
		{"a URL and no key", deployHost{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, nil, "https://10.0.2.110", ""},
	}
	for _, test := range tests {
		data, err := nodeSettings(secrets, appConfig{Name: "shop"}, test.target, test.gohost)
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

// gohost.env is read only when private, and a name it does not know is
// refused. An app with none has no values.
func TestReadGohostConfig(t *testing.T) {
	dir := t.TempDir()
	values, err := readGohostConfig(dir)
	if err != nil || len(values) != 0 {
		t.Fatalf("an app with no gohost.env gave %v, %v", values, err)
	}
	err = os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, gohostConfigName)
	err = os.WriteFile(path, []byte("LOGD_URL=https://logs.example.com\nLOGD_KEY=key\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	values, err = readGohostConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if values["LOGD_URL"] != "https://logs.example.com" || values["LOGD_KEY"] != "key" {
		t.Errorf("read %v", values)
	}
	err = os.Chmod(path, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, err = readGohostConfig(dir)
	if err == nil {
		t.Error("a gohost.env others can read was accepted")
	}
	err = os.WriteFile(path, []byte("LOG_KEY=key\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Chmod(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = readGohostConfig(dir)
	if err == nil {
		t.Error("an unknown name in gohost.env was accepted")
	}
}

// A host's private address reaches the node, and a bad one is refused before
// anything is sent.
func TestNodeSettingsHoldThePrivateAddress(t *testing.T) {
	secrets := t.TempDir()
	target := deployHost{Address: "203.0.113.10:44678", Private: "10.131.0.7/16"}
	data, err := nodeSettings(secrets, appConfig{Name: "shop"}, target, nil)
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
	_, err = nodeSettings(secrets, appConfig{Name: "shop"}, target, nil)
	if err == nil {
		t.Error("a private address with no network size was accepted")
	}
}

// The hostnames a host redirects reach the node.
func TestNodeSettingsHoldTheRedirects(t *testing.T) {
	secrets := t.TempDir()
	target := deployHost{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectFrom: []string{"www.example.com"}}
	data, err := nodeSettings(secrets, appConfig{Name: "demo"}, target, nil)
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
	target := deployHost{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectPort80: true}
	data, err := nodeSettings(t.TempDir(), appConfig{Name: "demo"}, target, nil)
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
	target := deployHost{Address: "203.0.113.10:44678", UpdateChannel: "testing", UpdateWindow: "thu 02:00"}
	data, err := nodeSettings(secrets, appConfig{Name: "shop"}, target, nil)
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
	_, err = nodeSettings(secrets, appConfig{Name: "shop"}, target, nil)
	if err == nil {
		t.Error("an unknown channel was accepted")
	}
}
