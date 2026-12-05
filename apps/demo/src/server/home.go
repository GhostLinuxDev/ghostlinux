package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

type appInfo struct {
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	AppVersion string `json:"app_version"`
}

var homeInfo appInfo

func homeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(homeInfo)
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
	return appInfo{Hostname: hostname, IP: appIPv4(), AppVersion: version}, nil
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
