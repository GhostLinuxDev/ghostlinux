// Package uids says which Linux user each process on a node runs as. The app
// has one user, the frontend another, and every background service another
// of its own, so the kernel stops one reading another's config and memory or
// signalling it. No user here is root.
package uids

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
)

const (
	// App is the user and group the node's app runs as.
	App = 65534
	// Frontend is the user and group of the frontend, which serves ports
	// 443 and 80.
	Frontend = 65533
	// FirstService and LastService bound the users given to services. The
	// range holds no user the node uses for anything else.
	FirstService = 20000
	LastService  = 29999
)

// Services gives each background service a user of its own. The zero value
// is ready to use, and safe for concurrent use.
//
// A service keeps its user until the node restarts, and may get another
// then. That is safe while nothing on a disk belongs to a service's user: a
// service has no file system it can write to.
type Services struct {
	mu     sync.Mutex
	byName map[string]int
}

// For returns the user for the service called name, choosing the next free
// one the first time it is asked.
func (s *Services) For(name string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid, found := s.byName[name]
	if found {
		return uid, nil
	}
	uid = FirstService + len(s.byName)
	if uid > LastService {
		return 0, errors.New("no user is left for another service; restart the node")
	}
	if s.byName == nil {
		s.byName = map[string]int{}
	}
	s.byName[name] = uid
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
