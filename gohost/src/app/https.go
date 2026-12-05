//go:build linux

package app

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/outbound"
)

// prepareSystem mounts /proc and, when dns is set, writes the resolvers DHCP
// supplied to /etc/resolv.conf.
func prepareSystem(dns bool) error {
	err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	if !dns {
		return nil
	}
	err = configureDNS()
	if err != nil {
		log.Printf("GoHost init: %v", err)
	}
	return nil
}

// quietKernelConsole keeps early boot messages, then leaves warnings and
// errors on the kernel consoles. Userspace writes directly to those consoles.
func quietKernelConsole() {
	const setConsoleLogLevel = 8 // Linux SYSLOG_ACTION_CONSOLE_LEVEL
	const warningsAndErrors = 5
	_, _, errno := syscall.Syscall(syscall.SYS_SYSLOG, setConsoleLogLevel, 0, warningsAndErrors)
	if errno != 0 {
		log.Printf("GoHost init: quiet kernel console: %v", errno)
	}
}

// useTLSCache keeps GoHost's Let's Encrypt cache on the boot disk, in a
// folder only root can reach, so a certificate survives a restart.
func useTLSCache() error {
	cache := filepath.Join(releaseMount, "gohost", "tls")
	err := os.MkdirAll(cache, 0700)
	if err != nil {
		return fmt.Errorf("create TLS cache: %w", err)
	}
	err = syscall.Mount(cache, "/run/private/tls", "", syscall.MS_BIND, "")
	if err != nil {
		return fmt.Errorf("mount TLS cache: %w", err)
	}
	return nil
}

func guestIPv4() string {
	debug := os.Getenv("GOHOST_APP_DEBUG") == "1"
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("GoHost network: list interfaces: %v", err)
		return ""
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
				addresses = append(addresses, iface.Name+" "+addr.String())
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
	return selected
}

func configureDNS() error {
	config, err := os.ReadFile("/proc/net/pnp")
	if err != nil {
		return fmt.Errorf("read DHCP DNS settings: %w", err)
	}
	var resolv strings.Builder
	for _, line := range strings.Split(string(config), "\n") {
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

func isGoHostPartition(path string) bool {
	_, label, ok := ext4Identity(path)
	return ok && label == "GOHOST"
}

// execApp replaces this process with the release at /app/app, which may
// connect to the TCP ports in ports and no others. An app listens on the
// port GoHost passed it in PORT.
func execApp(ports []int) error {
	// The app can never gain privileges, for example through a setuid file.
	// The setting belongs to the thread that asks for it, so this goroutine
	// stays on one thread until that thread becomes the app.
	runtime.LockOSThread()
	const prSetNoNewPrivs = 38
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	// Landlock limits this thread, which is the one that becomes the app, and
	// needs no_new_privs first. A release never starts without the limit.
	err := outbound.Restrict(ports)
	if err != nil {
		return fmt.Errorf("limit outbound ports: %w", err)
	}
	return syscall.Exec("/app/app", []string{"/app/app"}, os.Environ())
}
