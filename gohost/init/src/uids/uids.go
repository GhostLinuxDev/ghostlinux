// Package uids assigns distinct non-root identities to the app, proxy and services
// to isolate config, memory and signals.
package uids

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"sync"
)

const (
	// App is the user and group the node's app runs as.
	App     = 65534
	Manager = 65532
	// Proxy serves ports 443 and 80.
	Proxy = 65533
	// Reserve this UID range exclusively for services.
	FirstService = 20000
	LastService  = 29999
)

// ServiceUser derives a stable UID and GID from the service name so volume
// ownership survives reboots and node moves. Renaming can change the UID. Services
// checks for collisions.
func ServiceUser(name string) int {
	sum := sha256.Sum256([]byte(name))
	return FirstService + int(binary.BigEndian.Uint64(sum[:8])%(LastService-FirstService+1))
}

// Services rejects UID collisions. The zero value supports concurrent use.
type Services struct {
	mu sync.Mutex
	// names holds the service that has each user.
	names map[int]string
}

// For reserves the service UID until reboot, even after removal. A second name
// mapping to that UID is refused.
func (s *Services) For(name string) (int, error) {
	uid := ServiceUser(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	other, taken := s.names[uid]
	if taken && other != name {
		return 0, fmt.Errorf("the service %s would run as user %d, which the service %s on this node already has: rename one of them", name, uid, other)
	}
	if s.names == nil {
		s.names = map[int]string{}
	}
	s.names[uid] = name
	return uid, nil
}

// Parse accepts only decimal service IDs in range so corrupt input cannot select
// root or the app.
func Parse(text string) (int, error) {
	uid, err := strconv.Atoi(text)
	if err != nil || strconv.Itoa(uid) != text {
		return 0, fmt.Errorf("%q is not a user ID", text)
	}
	err = CheckService(uid)
	if err != nil {
		return 0, err
	}
	return uid, nil
}

// CheckService reports an error unless uid is a user a service may run as.
func CheckService(uid int) error {
	if uid < FirstService || uid > LastService {
		return fmt.Errorf("user %d is outside the range for services, %d to %d", uid, FirstService, LastService)
	}
	return nil
}
