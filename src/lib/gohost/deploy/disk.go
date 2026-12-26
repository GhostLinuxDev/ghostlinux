package deploy

import (
	"io/fs"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Only the breakdown is cached. Every poll still gets live free space.
// Serialize walks separately from deployment, allowing concurrent changes
// to invalidate the result even while a walk is in progress.
type usageCache struct {
	mu       sync.Mutex
	dirty    atomic.Bool
	measured time.Time
	used     []diskPart
}

func (c *usageCache) read(root string) []diskPart {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.dirty.Swap(false) && time.Since(c.measured) < 5*time.Second {
		return c.used
	}
	used, err := diskUsage(root)
	if err != nil {
		log.Printf("GoHost deploy: measure the boot disk: %v", err)
		c.measured = time.Time{}
		return nil
	}
	c.used, c.measured = used, time.Now()
	return used
}

func (s *Server) diskChanged() {
	if s.owner != nil && s.owner.node != nil {
		s = s.owner.node
	}
	s.usage.dirty.Store(true)
}

// disk is the space on the disk that holds a store, in bytes. Free counts
// what GoHost, as root, can still write.
type disk struct {
	Size int64 `json:"size"`
	Free int64 `json:"free"`
	// Used is what each part of the boot disk takes, largest first.
	Used []diskPart `json:"used,omitempty"`
}

// diskPart is the space one part of the boot disk takes: boot, the app's
// releases, the services' releases, or the rest.
type diskPart struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// diskUsage returns the space each part of the store at root takes on disk:
// boot for the kernel, initramfs and GRUB, releases for the app's releases,
// services for every service's, and other for the rest.
func diskUsage(root string) ([]diskPart, error) {
	parts := map[string]int64{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		parts[diskPartName(rel)] += allocated(info)
		return nil
	})
	if err != nil {
		return nil, err
	}
	used := make([]diskPart, 0, len(parts))
	for name, bytes := range parts {
		used = append(used, diskPart{Name: name, Bytes: bytes})
	}
	sort.Slice(used, func(i, j int) bool {
		if used[i].Bytes != used[j].Bytes {
			return used[i].Bytes > used[j].Bytes
		}
		return used[i].Name < used[j].Name
	})
	return used, nil
}

// diskPartName names the part of the boot disk that the path rel, relative
// to the store, is in.
func diskPartName(rel string) string {
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	switch first {
	case "boot", "releases", "services":
		return first
	}
	return "other"
}

// allocated returns the space a file takes on disk, which for a small file
// is more than its size.
func allocated(info fs.FileInfo) int64 {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok {
		return int64(stat.Blocks) * 512
	}
	return info.Size()
}

// diskSpace returns the space on the disk that holds root.
func diskSpace(root string) (disk, error) {
	var stat syscall.Statfs_t
	err := syscall.Statfs(root, &stat)
	if err != nil {
		return disk{}, err
	}
	return disk{Size: int64(stat.Blocks) * int64(stat.Bsize), Free: int64(stat.Bfree) * int64(stat.Bsize)}, nil
}
