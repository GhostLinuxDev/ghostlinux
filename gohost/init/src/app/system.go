//go:build linux

package app

import (
	"fmt"
	"log"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
)

// prepareSystem mounts /proc and writes the resolvers DHCP supplied to
// /etc/resolv.conf.
func prepareSystem() error {
	err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	err = network.ConfigureDNS()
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
