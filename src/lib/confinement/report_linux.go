// Package confinement checks the identity of a confined GoHost worker.
package confinement

import (
	"fmt"
	"log"
	"os"
	"syscall"
)

// Check runs after exec and reports the resulting confinement to the console.
func Check(name string, uid int) error {
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != uid || os.Getegid() != uid {
		return fmt.Errorf("%s: unexpected credentials", name)
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 {
		return fmt.Errorf("%s: cannot verify empty groups: %v %v", name, groups, err)
	}
	const prGetNoNewPrivs = 39
	noNewPrivs, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	if errno != 0 || noNewPrivs != 1 {
		return fmt.Errorf("%s: no_new_privs is not set", name)
	}
	entries, err := os.ReadDir("/")
	if err != nil {
		return err
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	log.Printf("%s: running as UID %d, GID %d, groups %v, no_new_privs %d, in a root of %v", name, uid, uid, groups, noNewPrivs, names)
	return nil
}
