package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

type appInfo struct {
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	AppVersion string `json:"app_version"`
	// Config is CHECK_CONFIG, from the config the app read when it started.
	// GoHost's checks set it.
	Config string `json:"config,omitempty"`
	// Root says what the app's root holds now, for GoHost's checks.
	Root string `json:"root"`
}

var homeInfo appInfo

// infoHandler describes the app as JSON, for GoHost's checks.
func infoHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	info := homeInfo
	info.Root = describeRoot()
	json.NewEncoder(w).Encode(info)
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
	return appInfo{Hostname: hostname, IP: appIPv4(), AppVersion: version, Config: config.Get("CHECK_CONFIG")}, nil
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
