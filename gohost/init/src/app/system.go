//go:build linux

package app

import (
	"fmt"
	"log"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
)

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

// After early boot, limit kernel console output to warnings and errors.
func quietKernelConsole() {
	const setConsoleLogLevel = 8 // Linux SYSLOG_ACTION_CONSOLE_LEVEL
	const warningsAndErrors = 5
	_, _, errno := syscall.Syscall(syscall.SYS_SYSLOG, setConsoleLogLevel, 0, warningsAndErrors)
	if errno != 0 {
		log.Printf("GoHost init: quiet kernel console: %v", errno)
	}
}
