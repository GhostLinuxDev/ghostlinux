//go:build linux

// Package app runs the node manager.
package app

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/live"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/confinement"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

var recentLogs = logbuffer.New(200)

func Run() {
	if err := confinement.Check("Manager", 65532); err != nil {
		log.Fatal(err)
	}
	log.SetOutput(io.MultiWriter(recentLogs.Writer(""), os.Stdout))
	host.Out = os.NewFile(3, "requests")
	go host.read(os.NewFile(4, "reports"))
	r, err := host.call(ipc.Request{Op: ipc.OpBoot, ID: ipc.Version})
	if err != nil {
		log.Fatalf("manager: boot: %v", err)
	}
	if r.Boot == nil || r.Boot.Protocol != ipc.Version {
		log.Fatal("manager: invalid boot reply")
	}
	host.boot = *r.Boot

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	runNode(ctx, stop)
	events.Flush(2 * time.Second)
	if restartRequested.Load() != 0 {
		recordStopping()
		if _, err := host.call(ipc.Request{Op: ipc.OpRestart}); err != nil {
			log.Print(err)
		}
	}
}

// Keep the deploy API available even if the app fails to start.
func runNode(ctx context.Context, stop context.CancelFunc) {
	clock := newBootClock(deploy.ReadStopping(releaseMount))
	loadNodeIdentity()
	keyring := loadKeyring()
	apps := live.New(ctx, func(id string, launch live.Launch) (*live.Process, error) {
		return startRelease(deploy.Trust{App: settingsApp(), Keyring: keyring}, id, launch)
	})
	defer apps.Shutdown()
	store := newStore(ctx, apps, keyring, clock)
	defer store.Services.Shutdown()
	configureTrust(store)

	tried := host.boot.Tried
	store.BootError = bootReleases(store, apps, tried)
	clock.times.App = clock.stage()

	store.Restart = func() {
		restartRequested.Store(int64(ipc.Uptime()))
		stop()
	}
	clock.times.API = clock.stage()
	clock.log()
	listening := setupUpdates(ctx, store, tried)
	handler := store.Handler()
	apps.Serve(activate, startFailed, store.Revert)
	for _, c := range host.unclaimed(store) {
		c.stop()
	}
	err := startDeployAPI(ctx, store, handler, listening)
	if err != nil {
		log.Printf("GoHost deploy: setup failed: %v", err)
	}
	<-ctx.Done()
}

func newStore(ctx context.Context, apps *live.Apps, keyring *keys.Keyring, clock *bootClock) *deploy.Server {
	store := &deploy.Server{
		Root:          releaseMount,
		Identity:      node,
		Keyring:       keyring,
		Configure:     applySettings,
		Activate:      apps.Activate,
		Restarts:      apps.Restarts,
		Logs:          recentLogs,
		Relaxed:       relaxedLimits,
		VolumeSpace:   volumeSpace,
		Boot:          &clock.times,
		Uptime:        ipc.Uptime,
		GoHost:        host.boot.GoHost,
		Initramfs:     host.boot.Initramfs,
		Kernel:        host.boot.Kernel,
		KernelRelease: kernelRelease(),
	}
	store.Services = &deploy.Services{Root: releaseMount + "/services", Keyring: keyring, VolumeSpace: volumeSpace}
	store.Services.New = func(name, kind string, logs *logbuffer.Buffer) deploy.Service {
		// A helper is kept among the services and never run.
		if kind == deploy.KindHelper {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			return deploy.NewHelper(filepath.Join(store.Services.Root, name), trust, func(id string, persist func() error) error {
				return apps.ActivateHelper(name, id, persist)
			})
		}
		return NewService(ctx, name, keyring, logs)
	}
	return store
}
