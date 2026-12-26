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
	// GohostRelease is GOHOST_RELEASE, or empty if unset.
	GohostRelease string `json:"gohost_release,omitempty"`
	// Config is CHECK_CONFIG at startup.
	Config string `json:"config,omitempty"`
	// Root says what the app's root holds now, for GoHost's checks.
	Root string `json:"root"`
	// Helpers lists each helper's first line as name=line, sorted by name.
	Helpers string `json:"helpers,omitempty"`
	// Data reports owner and first writer, or "" without a volume.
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

// describeData records the first release to use /data and reports it with the
// directory owner. It returns "" without a volume.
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

// runHelpers runs each helper without arguments or environment and reports its
// first line or error.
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
