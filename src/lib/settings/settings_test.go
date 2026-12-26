package settings

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSettings(t *testing.T) {
	ca := testCA(t)
	for _, test := range []struct {
		name string
		node Node
		want string
	}{
		{"an IP address", Node{App: "app", HTTPS: "203.0.113.10"}, "not a hostname"},
		{"a hostname", Node{App: "app", HTTPS: "www.example.com", Name: "ghost-a", Debug: true}, ""},
		{"a log URL", Node{App: "app", HTTPS: "app.example.com", LogURL: "https://10.0.2.110", LogKey: "key", LogCA: ca}, ""},
		{"hostnames to redirect", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"www.example.com", "example.org"}}, ""},
		{"a redirect to an IP address", Node{App: "app", HTTPS: "10.0.0.1", RedirectFrom: []string{"www.example.com"}}, "not a hostname"},
		{"a redirect from an IP address", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"10.0.0.1"}}, "is not a hostname"},
		{"a redirect from a bare name", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"www"}}, "is not a hostname"},
		{"a redirect from the public address", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"Example.com"}}, "listed twice"},
		{"a redirect listed twice", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"a.example.com", "a.example.com"}}, "listed twice"},
		{"too many redirects", Node{App: "app", HTTPS: "example.com", RedirectFrom: []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test", "i.test"}}, "at most"},
		{"a private address", Node{App: "app", HTTPS: "www.example.com", Private: "10.131.0.7/16"}, ""},
		{"a private address with no size", Node{App: "app", HTTPS: "app.example.com", Private: "10.131.0.7"}, "private address"},
		{"a public address as private", Node{App: "app", HTTPS: "app.example.com", Private: "203.0.113.10/20"}, "private range"},
		{"a private IPv6 address", Node{App: "app", HTTPS: "app.example.com", Private: "fd00::1/64"}, "private address"},
		{"a private network's own address", Node{App: "app", HTTPS: "app.example.com", Private: "10.131.0.0/16"}, "not a host's"},
		{"a private network's broadcast address", Node{App: "app", HTTPS: "app.example.com", Private: "10.131.255.255/16"}, "not a host's"},
		{"a private network of one address", Node{App: "app", HTTPS: "app.example.com", Private: "10.131.0.7/32"}, "private address"},
		{"addresses to deploy from", Node{App: "app", HTTPS: "app.example.com", DeployFrom: []string{"203.0.113.7", "198.51.100.0/24"}}, ""},
		{"an IPv6 address to deploy from", Node{App: "app", HTTPS: "app.example.com", DeployFrom: []string{"2001:db8::1"}}, "IPv4"},
		{"a name to deploy from", Node{App: "app", HTTPS: "app.example.com", DeployFrom: []string{"office.example.com"}}, "deploy_from"},
		{"too many to deploy from", Node{App: "app", HTTPS: "app.example.com", DeployFrom: slices.Repeat([]string{"203.0.113.7"}, maxDeployFrom+1)}, "at most"},
		{"no app", Node{HTTPS: "app.example.com"}, "app name"},
		{"a bad app", Node{App: "../app", HTTPS: "app.example.com"}, "app name"},
		{"no address", Node{App: "app"}, "not a hostname"},
		{"a bare name", Node{App: "app", HTTPS: "localhost"}, "not a hostname"},
		{"IPv6", Node{App: "app", HTTPS: "::1"}, "not a hostname"},
		{"a bad node name", Node{App: "app", HTTPS: "app.example.com", Name: "a b"}, "node name"},
		{"a bad log URL", Node{App: "app", HTTPS: "app.example.com", LogURL: "logs"}, "log URL"},
		{"a log URL with a path", Node{App: "app", HTTPS: "app.example.com", LogURL: "http://logs/events"}, "log URL"},
		{"an app named as GoHost's source", Node{App: "app.gohost", HTTPS: "app.example.com"}, "may not end"},
		{"a key with no address", Node{App: "app", HTTPS: "app.example.com", LogKey: "key"}, "needs a log URL"},
		{"a key of two lines", Node{App: "app", HTTPS: "app.example.com", LogURL: "http://logs", LogKey: "a\nb"}, "log key"},
		{"a bad log CA", Node{App: "app", HTTPS: "app.example.com", LogURL: "http://logs", LogCA: "x"}, "log CA"},
	} {
		data, err := test.node.Encode()
		if test.want != "" {
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("%s: %v, want %q", test.name, err, test.want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		parsed, err := Parse(data)
		test.node.Schema = 1
		if err != nil || !reflect.DeepEqual(parsed, test.node) {
			t.Errorf("%s: parsed %+v, %v", test.name, parsed, err)
		}
	}
}

func TestDeployAllows(t *testing.T) {
	node := Node{DeployFrom: []string{"203.0.113.7", "198.51.100.9/24"}}
	for address, want := range map[string]bool{
		"203.0.113.7": true, "203.0.113.8": false, "198.51.100.200": true, "198.51.101.1": false,
		"::ffff:203.0.113.7": true, "2001:db8::1": false,
	} {
		if got := node.DeployAllows(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: allowed %t, want %t", address, got, want)
		}
	}
	if !(Node{}).DeployAllows(netip.MustParseAddr("192.0.2.1")) {
		t.Error("a node with no deploy_from refused an address")
	}
}

func TestParseRefusesWhatEncodeWould(t *testing.T) {
	for _, data := range []string{
		``, `{`, `{"schema":2,"app":"app","https":"10.0.0.1"}`, `{"schema":1,"https":"10.0.0.1"}`,
		`{"schema":1,"app":"app"}`, `{"schema":1,"app":"app","https":"` + strings.Repeat("a", MaxSize) + `"}`,
	} {
		_, err := Parse([]byte(data))
		if err == nil {
			t.Errorf("parsed %.40q", data)
		}
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	_, err := Load(path)
	if !errors.Is(err, ErrNone) {
		t.Fatalf("no file: %v", err)
	}
	data, err := Node{App: "app", HTTPS: "app.example.com"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatal(err)
	}
	node, err := Load(path)
	if err != nil || node.App != "app" || node.HTTPS != "app.example.com" {
		t.Fatalf("loaded %+v, %v", node, err)
	}
}

func TestLogSource(t *testing.T) {
	if got := (Node{App: "app"}).LogSource(); got != "app.gohost" {
		t.Errorf("the source of GoHost's events is %q", got)
	}
}

func TestUpdateSettings(t *testing.T) {
	base := Node{App: "demo", HTTPS: "example.com", Name: "demo-1"}
	for _, bad := range []Node{
		{UpdateChannel: "beta"},
		{UpdateWindow: "tuesday 03:00"},
		{UpdateWindow: "tue 03:15"},
		{UpdateWindow: "tue 25:00"},
		{UpdateWindow: "daily"},
		{UpdateWindow: "daily 03:15"},
		{UpdateWindow: "everyday 03:00"},
		{UpdateURLs: []string{"http://example.com/releases"}},
		{UpdateURLs: []string{"https://example.com/releases/"}},
		{UpdateURLs: []string{"https://example.com/releases?x=1"}},
		{UpdateURLs: []string{"https://a.com", "https://b.com", "https://c.com", "https://d.com", "https://e.com"}},
	} {
		node := base
		node.UpdateChannel, node.UpdateWindow, node.UpdateURLs = bad.UpdateChannel, bad.UpdateWindow, bad.UpdateURLs
		_, err := node.Encode()
		if err == nil {
			t.Errorf("encoded %+v", bad)
		}
	}
	node := base
	node.UpdateChannel, node.UpdateWindow, node.UpdateURLs = channelTesting, "Wed 22:30", []string{"https://mirror.example.com:8443/ghost/releases"}
	data, err := node.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Channel() != channelTesting || parsed.Window().String() != "wed 22:30" || parsed.URLs()[0] != node.UpdateURLs[0] {
		t.Fatalf("parsed %+v", parsed)
	}
	node.UpdateWindow = "Daily 07:00"
	data, err = node.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if window := parsed.Window(); !window.Daily || window.String() != "daily 07:00" {
		t.Fatalf("a daily window parsed as %+v", window)
	}
	node.UpdateCA = "not a certificate"
	_, err = node.Encode()
	if err == nil {
		t.Error("encoded an update CA that is not PEM")
	}
	node.UpdateCA = testCA(t)
	_, err = node.Encode()
	if err != nil {
		t.Error(err)
	}
	if base.Channel() != channelStable || !slices.Equal(base.URLs(), []string{"https://updates.ghostlinux.dev", "https://github.com/GhostLinuxDev/ghostlinux/releases/download"}) {
		t.Fatalf("defaults: %s %v", base.Channel(), base.URLs())
	}

	// The default window is a night-time slot that differs between names.
	windows := map[string]bool{}
	for i := range 20 {
		node := Node{App: "demo", Name: fmt.Sprintf("node-%d", i)}
		window := node.Window()
		if window.Start < time.Hour || window.Start+windowLength > 5*time.Hour {
			t.Fatalf("%s has window %s", node.Name, window)
		}
		if node.Window() != window {
			t.Fatal("the default window changed")
		}
		windows[window.String()] = true
	}
	if len(windows) < 10 {
		t.Fatalf("20 names have only %d windows", len(windows))
	}
}

func TestWindow(t *testing.T) {
	// Tuesday 23:00 to Wednesday 01:00, across midnight.
	window := Window{Day: time.Tuesday, Start: 23 * time.Hour}
	at := func(day, hour, minute int) time.Time {
		// 1 December 2026 is a Tuesday.
		return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
	}
	for _, test := range []struct {
		t    time.Time
		in   bool
		next time.Time
	}{
		{at(1, 22, 59), false, at(1, 23, 0)},
		{at(1, 23, 0), true, at(1, 23, 0)},
		{at(2, 0, 59), true, at(1, 23, 0)},
		{at(2, 1, 0), false, at(8, 23, 0)},
		{at(7, 12, 0), false, at(8, 23, 0)},
	} {
		if window.Contains(test.t) != test.in || !window.Next(test.t).Equal(test.next) {
			t.Errorf("%s: in %v next %s", test.t, window.Contains(test.t), window.Next(test.t))
		}
	}
	// Another time zone is the same instant.
	if !window.Contains(at(1, 23, 30).In(time.FixedZone("", 5*3600))) {
		t.Error("a time in another zone is outside the window")
	}
}

func TestDailyWindow(t *testing.T) {
	// 23:00 to 01:00 every day, across midnight.
	window, err := ParseWindow("daily 23:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
	}
	for _, test := range []struct {
		t    time.Time
		in   bool
		next time.Time
	}{
		{at(1, 22, 59), false, at(1, 23, 0)},
		{at(1, 23, 0), true, at(1, 23, 0)},
		{at(2, 0, 59), true, at(1, 23, 0)},
		{at(2, 1, 0), false, at(2, 23, 0)},
		{at(5, 12, 0), false, at(5, 23, 0)},
		{at(6, 23, 30), true, at(6, 23, 0)},
		{at(31, 23, 59), true, at(31, 23, 0)},
		{at(31, 12, 0), false, at(31, 23, 0)},
	} {
		if window.Contains(test.t) != test.in || !window.Next(test.t).Equal(test.next) {
			t.Errorf("%s: in %v next %s", test.t, window.Contains(test.t), window.Next(test.t))
		}
	}
	// A daily window in the morning, as the canary's is.
	window, err = ParseWindow("daily 07:00")
	if err != nil {
		t.Fatal(err)
	}
	if window.Contains(at(3, 6, 59)) || !window.Contains(at(3, 7, 0)) || !window.Contains(at(3, 8, 59)) || window.Contains(at(3, 9, 0)) {
		t.Error("the daily 07:00 window is not 07:00 to 09:00")
	}
}
