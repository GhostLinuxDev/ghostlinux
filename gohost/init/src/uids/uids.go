// Package uids says which Linux user each process on a node runs as. The app
// has one user, the proxy another, and every background service another
// of its own, so the kernel stops one reading another's config and memory or
// signalling it. No user here is root.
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
	// Proxy is the user and group of the proxy, which serves ports
	// 443 and 80.
	Proxy = 65533
	// FirstService and LastService bound the users given to services. The
	// range holds no user the node uses for anything else.
	FirstService = 20000
	LastService  = 29999
)

// ServiceUser is the user and group of the service called name: FirstService
// plus the first eight bytes of the SHA-256 of its name, as a big-endian
// number, modulo the size of the range. Nothing is stored, so a name has the
// same user on every node and after every restart, and files that a service
// keeps on a volume are still its own when the volume moves to another node.
// Renaming a service changes its user. The number is no secret: what keeps
// services apart is that their numbers differ, which Services checks.
func ServiceUser(name string) int {
	sum := sha256.Sum256([]byte(name))
	return FirstService + int(binary.BigEndian.Uint64(sum[:8])%(LastService-FirstService+1))
}

// Services gives each background service its user, and refuses one whose
// user another service on the node already has. The zero value is ready to
// use, and safe for concurrent use.
type Services struct {
	mu sync.Mutex
	// names holds the service that has each user.
	names map[int]string
}

// For returns the user for the service called name, which is ServiceUser's.
// Two names may give the same number, about once in a thousand nodes of
// five services. The second to ask is refused, and keeps being refused until
// the node restarts, even if the first is removed.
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

// Parse reads a service's user as For returned it and one process passed it
// to another. It refuses anything that is not a plain number in the range
// for services, so a damaged value can never start a service as root or as
// the app.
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
