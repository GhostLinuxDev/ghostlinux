package config

import (
	"fmt"
	"sort"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// Host returns the host called name in ghost.json.
func (app App) Host(name string) (Host, error) {
	host, ok := app.Hosts[name]
	if !ok {
		return Host{}, exit.Usage(fmt.Errorf("name a host in %s with --host", FileName))
	}
	return host, nil
}

// Targets returns the names of the hosts a command acts on, in name order:
// name alone, or with none named every host in ghost.json that is not marked
// manual. A command works through them in turn and stops at the first to fail.
func (app App) Targets(name string) ([]string, error) {
	if name != "" {
		_, err := app.Host(name)
		if err != nil {
			return nil, err
		}
		return []string{name}, nil
	}
	var names []string
	for name, host := range app.Hosts {
		if !host.Manual {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, exit.Usage(fmt.Errorf("no hosts to act on in %s; add one, or name a manual one with --host", FileName))
	}
	sort.Strings(names)
	return names, nil
}
