package app

import (
	"io"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

// A deploy always needs a fresh candidate. At boot prefer the process already
// serving traffic if two copies of the selected release survived the manager.
func (h *control) adopt(q ipc.Request, candidate bool, out io.Writer) (match, stale *child) {
	if candidate {
		return nil, nil
	}
	spec := q.Spec()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.children {
		if !c.inherited || c.Service != q.Service {
			continue
		}
		if c.Spec == spec {
			match = c
			if c.ID == h.boot.Active {
				break
			}
		} else if q.Service != "" {
			// Init allows only one process per service name.
			c.inherited = false
			return nil, c
		}
	}
	if match != nil {
		match.inherited = false
		match.output = out
	}
	return match, nil
}

// Init retires the previous active app. Service supervisors start asynchronously
// and may still need to claim their selected releases.
func (h *control) unclaimed(server *deploy.Server) []*child {
	var unused []*child
	for _, p := range h.boot.Processes {
		if p.Service != "" && server.App != "" {
			id, err := deploy.Selected(filepath.Join(server.Services.Root, p.Service))
			if err == nil && id == p.Release {
				continue
			}
		}
		h.mu.Lock()
		c := h.children[p.ID]
		if c != nil && c.inherited {
			c.inherited = false
			if c.ID != h.boot.Active {
				unused = append(unused, c)
			}
		}
		h.mu.Unlock()
	}
	h.boot.Processes = nil
	return unused
}
