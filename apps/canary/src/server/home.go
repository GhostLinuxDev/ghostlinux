package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

type appInfo struct {
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	AppVersion string `json:"app_version"`
	// GohostRelease is the release of Ghost Linux the node booted, from
	// GOHOST_RELEASE, such as 2026.12.7, or empty if GoHost does not say.
	GohostRelease string `json:"gohost_release,omitempty"`
	// Config is CHECK_CONFIG, from the config the app read when it started.
	// GoHost's checks set it.
	Config string `json:"config,omitempty"`
	// Root says what the app's root holds now, for GoHost's checks.
	Root string `json:"root"`
	// Helpers is what each helper in /helpers printed when the app ran it,
	// as name=line, in order of name and separated by "; ", for GoHost's
	// checks.
	Helpers string `json:"helpers,omitempty"`
	// Data says what the app found at /data, the volume its release names:
	// the owner of its top folder and the release that first wrote to it.
	// It is empty for an app with no volume.
	Data string `json:"data,omitempty"`
}

var homeInfo appInfo

// infoHandler describes the app as JSON, for GoHost's checks.
func infoHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	info := homeInfo
	info.Root = describeRoot()
	info.Helpers = runHelpers(r.Context())
	info.Data = describeData(info.AppVersion)
	json.NewEncoder(w).Encode(info)
}

// dataDir is where GoHost puts the volume an app names in ghost.json.
const dataDir = "/data"

// describeData says who owns the app's volume and which release first wrote
// to it, such as "owner=65534 kept=4f2a…", writing that release's name the
// first time. An app with no volume has no /data, and gets "".
func describeData(version string) string {
	info, err := os.Stat(dataDir)
	if err != nil {
		return ""
	}
	owner := "unknown"
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok {
		owner = strconv.FormatUint(uint64(stat.Uid), 10)
	}
	kept := filepath.Join(dataDir, "kept")
	content, err := os.ReadFile(kept)
	if errors.Is(err, fs.ErrNotExist) {
		content = []byte(version)
		err = os.WriteFile(kept, content, 0600)
	}
	if err != nil {
		return "owner=" + owner + " error=" + err.Error()
	}
	return "owner=" + owner + " kept=" + string(content)
}

// helpersDir is where GoHost puts the helpers an app lists in ghost.json.
const helpersDir = "/helpers"

// runHelpers runs each helper GoHost gave the app, with no arguments and an
// empty environment, and returns the first line each printed, or why it did
// not run, as name=line. An app that lists no helpers has none.
func runHelpers(ctx context.Context) string {
	entries, err := os.ReadDir(helpersDir)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var helpers []string
	for _, entry := range entries {
		cmd := exec.CommandContext(ctx, filepath.Join(helpersDir, entry.Name()))
		cmd.Env = []string{}
		output, err := cmd.Output()
		line, _, _ := strings.Cut(string(output), "\n")
		if err != nil {
			line = "error: " + err.Error()
		}
		helpers = append(helpers, entry.Name()+"="+line)
	}
	return strings.Join(helpers, "; ")
}

// describeRoot says whether the app's config file, /proc and GoHost's own
// files are there, such as "config=absent proc=absent private=absent".
func describeRoot() string {
	paths := []struct{ name, path string }{
		{"config", os.Getenv(config.FileVariable)},
		{"proc", "/proc"},
		{"private", "/run/private"},
	}
	var fields []string
	for _, p := range paths {
		state := "absent"
		_, err := os.Stat(p.path)
		if p.path != "" && err == nil {
			state = "present"
		}
		fields = append(fields, p.name+"="+state)
	}
	return strings.Join(fields, " ")
}

func describeApp() (appInfo, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return appInfo{}, err
	}
	version, err := release.OfExecutable()
	if err != nil {
		return appInfo{}, err
	}
	return appInfo{Hostname: hostname, IP: appIPv4(), AppVersion: version, GohostRelease: os.Getenv("GOHOST_RELEASE"),
		Config: config.Get("CHECK_CONFIG")}, nil
}

func appIPv4() string {
	if ip := net.ParseIP(os.Getenv("GOHOST_APP_IPV4")); ip.To4() != nil {
		return ip.String()
	}
	if device, err := net.InterfaceByName("eth0"); err == nil {
		if addrs, err := device.Addrs(); err == nil {
			if ip := firstIPv4(addrs); ip != "" {
				return ip
			}
		}
	}
	addrs, _ := net.InterfaceAddrs()
	if ip := firstIPv4(addrs); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func firstIPv4(addrs []net.Addr) string {
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return ""
}
