//go:build linux

package app

import (
	"context"
	"io"
	"log"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

var started = ipc.Uptime()

type supervisor struct {
	ctx       context.Context
	stop      context.CancelFunc
	console   io.Writer
	boot      ipc.Boot
	security  authority
	web       bool
	proxy     sync.WaitGroup
	users     uids.Services
	next      uint64
	mu        sync.Mutex
	reports   *ipc.Writer
	children  map[uint64]*workload
	trial     appTrial
	lostID    uint64
	lostTrial appTrial
	active    uint64
	target    route.Target
	sendRoute func(route.Target)
}

func runNode(ctx context.Context, stop context.CancelFunc, console io.Writer, disk string) {
	h := &supervisor{ctx: ctx, stop: stop, console: console, children: make(map[uint64]*workload)}
	if err := h.prepare(disk); err != nil {
		log.Printf("GoHost init: %v", err)
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		err := h.manager()
		if ctx.Err() != nil {
			break
		}
		log.Printf("GoHost manager exited: %v; restarting", err)
		select {
		case <-ctx.Done():
		case <-time.After(restartDelay):
		}
	}
	h.shutdown()
	h.proxy.Wait()
}

func (h *supervisor) prepare(disk string) error {
	if err := bootdisk.Mount(disk); err != nil {
		return err
	}
	h.boot.Started, h.boot.Mounted = started, ipc.Uptime()
	if err := network.ConfigureDNS(); err != nil {
		log.Printf("GoHost init: %v", err)
	}
	go reapOrphans(h.ctx)
	if err := bootdisk.Prepare(); err != nil {
		return err
	}
	network.SetAppIPv4()
	b := &h.boot
	b.Protocol, b.Tried = ipc.Version, trialTimer != nil
	var err error
	b.GoHost, err = storage.HashFile("/init")
	if err != nil {
		return err
	}
	b.Kernel, b.Initramfs, err = bootfiles.Booted(bootdisk.Root, b.Tried)
	if err != nil {
		log.Printf("GoHost init: boot files: %v", err)
	}
	diskFiles := bootfiles.Store{Root: bootdisk.Root}
	if err := diskFiles.Cleanup(); err != nil {
		log.Print(err)
	}
	if err := diskFiles.InstallBootLoader("/grub"); err != nil {
		log.Print(err)
	}
	return h.security.open(*b)
}
