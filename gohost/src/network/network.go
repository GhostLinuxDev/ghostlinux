//go:build linux

// Package network configures GoHost interfaces and DNS.
package network

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// SetAppIPv4 passes the preferred non-loopback address to app processes.
func SetAppIPv4() {
	debug := os.Getenv("GOHOST_APP_DEBUG") == "1"
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("GoHost network: list interfaces: %v", err)
		return
	}
	var addresses []string
	var selected string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		assigned, err := iface.Addrs()
		if err != nil {
			log.Printf("GoHost network: read %s addresses: %v", iface.Name, err)
			continue
		}
		for _, addr := range assigned {
			if ip, _, err := net.ParseCIDR(addr.String()); err == nil && ip.To4() != nil {
				if debug {
					addresses = append(addresses, iface.Name+" "+addr.String())
				}
				if selected == "" || iface.Name == "eth0" {
					selected = ip.String()
				}
			}
		}
	}
	if debug && len(addresses) == 0 {
		log.Print("GoHost network: no non-loopback IPv4 address")
	} else if debug {
		log.Printf("GoHost network: IPv4 %s", strings.Join(addresses, ", "))
	}
	if selected != "" {
		os.Setenv("GOHOST_APP_IPV4", selected)
	}
}

func ConfigureDNS() error {
	config, err := os.ReadFile("/proc/net/pnp")
	if err != nil {
		return fmt.Errorf("read DHCP DNS settings: %w", err)
	}
	var resolv strings.Builder
	for line := range strings.SplitSeq(string(config), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "nameserver" && net.ParseIP(fields[1]) != nil {
			fmt.Fprintf(&resolv, "nameserver %s\n", fields[1])
		}
	}
	if resolv.Len() == 0 {
		return fmt.Errorf("DHCP supplied no DNS resolver")
	}
	return os.WriteFile("/etc/resolv.conf", []byte(resolv.String()), 0644)
}

// ConfigurePrivate sets up the optional second network interface.
func ConfigurePrivate(address string) {
	if address != "" {
		// Before the events below, since the log URL may be on the private network.
		prefix, err := settings.ParsePrivate(address)
		if err == nil {
			err = configurePrivate(prefix)
		}
		if err != nil {
			log.Printf("GoHost network: no private address: %v", err)
		} else {
			log.Printf("GoHost network: private IPv4 %s %s", privateCard, prefix)
		}
	}
	// GoHost's events are printed, and also sent to the log URL if there is
	// one, under a source and with a key of GoHost's own for each app.
}
