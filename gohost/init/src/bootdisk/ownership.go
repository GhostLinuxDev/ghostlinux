//go:build linux

package bootdisk

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

// Prepare keeps legacy paths usable by a fallback boot. The root stays
// root-owned and sticky so the manager cannot rename boot, gohost or keys.
// Only migrate while the disk has never been writable by a worker.
func Prepare() error {
	info, err := os.Stat(Root)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSticky != 0 {
		return nil
	}
	for _, name := range []string{"boot", "gohost", "lost+found", "gohost/tls"} {
		path := filepath.Join(Root, name)
		if err = os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err = os.Lstat(path)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 && name != "gohost/tls" {
			return errors.New("invalid system directory")
		}
		if err = os.Chmod(path, 0700); err != nil {
			return err
		}
	}
	// Reserve this name before enabling writes, even on an unclaimed node.
	f, err := os.OpenFile(Root+"/keys.json", os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	f.Close()
	entries, err := os.ReadDir(Root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name, uid := e.Name(), uids.Manager
		switch name {
		case "boot", "lost+found", "keys.json":
			continue
		case "gohost":
			name, uid = "gohost/tls", uids.Proxy
		}
		err = filepath.WalkDir(filepath.Join(Root, name), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				return errors.New("unexpected symlink on legacy disk")
			}
			return os.Lchown(path, uid, uid)
		})
		if err != nil {
			return err
		}
	}
	if err = os.Chown(Root, 0, uids.Manager); err != nil {
		return err
	}
	if err = os.Chmod(Root, os.ModeSticky|0770); err != nil {
		return err
	}
	return storage.SyncDir(Root)
}
