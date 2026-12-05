package deploy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/outbound"
)

const (
	// portsFile is the outbound TCP ports the running release was started
	// with.
	portsFile = "ports"
	// stagedPortsFile is the list a signed intent asked for, used by the
	// activation it started and kept once that activation succeeds.
	stagedPortsFile = "ports.next"
)

// OutboundPorts returns the TCP ports a new process in the store at root may
// connect to. A candidate gets the list its deploy intent named. A restart of
// the running release keeps the list it was activated with. A store with no
// list allows none.
func OutboundPorts(root string, candidate bool) ([]int, error) {
	names := []string{portsFile}
	if candidate {
		names = []string{stagedPortsFile, portsFile}
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var ports []int
		err = json.Unmarshal(data, &ports)
		if err == nil {
			err = outbound.Check(ports)
		}
		if err != nil {
			return nil, errors.New("the stored outbound ports cannot be read; deploy again")
		}
		return ports, nil
	}
	return nil, nil
}

// stagePorts stores the ports an intent named for the activation it starts,
// or clears the staged list when they are what the release already runs
// with. The caller holds mu.
func (s *Server) stagePorts(ports []int) error {
	current, err := OutboundPorts(s.Root, false)
	// A list that cannot be read is replaced.
	if err == nil && slices.Equal(current, ports) {
		return s.dropStagedPorts()
	}
	data, err := json.Marshal(append([]int{}, ports...))
	if err != nil {
		return err
	}
	return writeFileSynced(s.Root, stagedPortsFile, data)
}

// portsPending reports whether a staged list is waiting for an activation.
func (s *Server) portsPending() bool {
	_, err := os.Lstat(filepath.Join(s.Root, stagedPortsFile))
	return err == nil
}

// keepStagedPorts makes the staged list the one restarts use. Call it once a
// release has passed its health check with that list.
func (s *Server) keepStagedPorts() error {
	if !s.portsPending() {
		return nil
	}
	err := os.Rename(filepath.Join(s.Root, stagedPortsFile), filepath.Join(s.Root, portsFile))
	if err != nil {
		return err
	}
	return syncDir(s.Root)
}

// dropStagedPorts deletes a staged list, so that the next start uses the
// stored one. The caller holds mu.
func (s *Server) dropStagedPorts() error {
	err := os.Remove(filepath.Join(s.Root, stagedPortsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(s.Root)
}
