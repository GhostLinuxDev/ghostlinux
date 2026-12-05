//go:build linux

package outbound

import (
	"fmt"
	"syscall"
	"unsafe"
)

// The Landlock system calls and constants, from the kernel's
// include/uapi/linux/landlock.h. The call numbers are the same on every
// architecture GoHost could run on.
const (
	sysCreateRuleset = 444
	sysAddRule       = 445
	sysRestrictSelf  = 446

	// createRulesetVersion asks landlock_create_ruleset for the ABI version.
	createRulesetVersion = 1
	// networkABI is the first version that controls TCP ports, in Linux 6.7.
	networkABI = 4
	// accessNetConnectTCP is the right to connect a TCP socket to a port.
	accessNetConnectTCP = 1 << 1
	// ruleNetPort is the rule type that allows a port.
	ruleNetPort = 2
)

// rulesetAttr is the start of struct landlock_ruleset_attr. The kernel takes
// its size, so the fields added after ABI 4 can be left off.
type rulesetAttr struct {
	handledAccessFS  uint64
	handledAccessNet uint64
}

// netPortAttr is struct landlock_net_port_attr.
type netPortAttr struct {
	allowedAccess uint64
	port          uint64
}

// Restrict stops the calling thread, and whatever it becomes with exec, from
// connecting a TCP socket to any port not in ports. With no ports it can
// make no TCP connection at all. The limit can never be lifted, and children
// inherit it.
//
// The caller must have locked its goroutine to its thread and set
// no_new_privs on it. An error means nothing was restricted, and the caller
// must not go on to run the release.
func Restrict(ports []int) error {
	err := Check(ports)
	if err != nil {
		return err
	}
	abi, _, errno := syscall.Syscall(sysCreateRuleset, 0, 0, createRulesetVersion)
	if errno != 0 {
		return fmt.Errorf("Landlock is not available in this kernel: %w", errno)
	}
	if abi < networkABI {
		return fmt.Errorf("Landlock ABI %d cannot limit TCP ports, which needs ABI %d", abi, networkABI)
	}
	ruleset := rulesetAttr{handledAccessNet: accessNetConnectTCP}
	fd, _, errno := syscall.Syscall(sysCreateRuleset, uintptr(unsafe.Pointer(&ruleset)), unsafe.Sizeof(ruleset), 0)
	if errno != 0 {
		return fmt.Errorf("create Landlock ruleset: %w", errno)
	}
	defer syscall.Close(int(fd))
	for _, port := range ports {
		rule := netPortAttr{allowedAccess: accessNetConnectTCP, port: uint64(port)}
		_, _, errno = syscall.Syscall6(sysAddRule, fd, ruleNetPort, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if errno != 0 {
			return fmt.Errorf("allow outbound port %d: %w", port, errno)
		}
	}
	_, _, errno = syscall.Syscall(sysRestrictSelf, fd, 0, 0)
	if errno != 0 {
		return fmt.Errorf("apply Landlock ruleset: %w", errno)
	}
	return nil
}
