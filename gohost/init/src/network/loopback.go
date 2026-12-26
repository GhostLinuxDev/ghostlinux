//go:build linux

package network

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// BringUpLoopback ensures apps are reachable even if eth0 setup skipped it.
func BringUpLoopback() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return bringUp(fd, "lo")
}

// bringUp sets an interface's up flag, unless it is set already.
func bringUp(fd int, name string) error {
	// struct ifreq: a 16 byte interface name, then a union holding the flags.
	var request struct {
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(request.name[:], name)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return fmt.Errorf("read the flags of %s: %w", name, errno)
	}
	if request.flags&syscall.IFF_UP != 0 {
		return nil
	}
	request.flags |= syscall.IFF_UP
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return fmt.Errorf("bring up %s: %w", name, errno)
	}
	return nil
}

// Kernel DHCP configures only the public interface.
const privateCard = "eth1"

// The private subnet uses the second interface. Default traffic stays on eth0.
func configurePrivate(prefix netip.Prefix) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	err = setAddress(fd, privateCard, syscall.SIOCSIFADDR, prefix.Addr().As4())
	if err != nil {
		return fmt.Errorf("set the address of %s: %w", privateCard, err)
	}
	// The kernel guessed a mask from the address, which this replaces.
	var mask [4]byte
	copy(mask[:], net.CIDRMask(prefix.Bits(), 32))
	err = setAddress(fd, privateCard, syscall.SIOCSIFNETMASK, mask)
	if err != nil {
		return fmt.Errorf("set the netmask of %s: %w", privateCard, err)
	}
	return bringUp(fd, privateCard)
}

func setAddress(fd int, name string, command uintptr, address [4]byte) error {
	// ifreq starts with a 16-byte name, then a union with sockaddr_in.
	var request struct {
		name    [syscall.IFNAMSIZ]byte
		family  uint16
		port    uint16
		address [4]byte
		_       [16]byte
	}
	copy(request.name[:], name)
	request.family = syscall.AF_INET
	request.address = address
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), command, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return errno
	}
	return nil
}
