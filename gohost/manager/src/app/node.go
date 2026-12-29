//go:build linux

// Package app runs the node manager.
package app

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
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
	server := newServer(ctx, apps, keyring, clock)
	defer server.Services.Shutdown()
	configureTrust(server)

	tried := host.boot.Tried
	server.BootError = bootReleases(server, apps, tried)
	clock.times.App = clock.stage()

	server.Restart = func() {
		restartRequested.Store(int64(ipc.Uptime()))
		stop()
	}
	clock.times.API = clock.stage()
	clock.log()
	listening := setupUpdates(ctx, server, tried)
	handler := server.Handler()
	apps.Serve(activate, startFailed, server.Revert)
	for _, c := range host.unclaimed(server) {
		c.stop()
	}
	err := startDeployAPI(ctx, server, handler, listening)
	if err != nil {
		log.Printf("GoHost deploy: setup failed: %v", err)
	}
	<-ctx.Done()
}

func newServer(ctx context.Context, apps *live.Apps, keyring *keys.Keyring, clock *bootClock) *deploy.Server {
	services := &deploy.Services{Root: releaseMount + "/services"}
	services.New = func(root string, trust deploy.Trust, logs *logbuffer.Buffer) deploy.Service {
		if trust.Kind == deploy.KindHelper {
			return deploy.NewHelper(root, trust, apps.ActivateHelper)
		}
		return &service{root: root, trust: trust, ctx: ctx, tail: logs}
	}
	return &deploy.Server{
		Services: services,
		Store: deploy.Store{
			Root: releaseMount, Keyring: keyring, Logs: recentLogs,
			Activate: apps.Activate, Restarts: apps.Restarts,
		},
		VolumeSpace:   volumeSpace,
		Identity:      node,
		Configure:     applySettings,
		Relaxed:       relaxedLimits,
		Boot:          &clock.times,
		Uptime:        ipc.Uptime,
		GoHost:        host.boot.GoHost,
		Initramfs:     host.boot.Initramfs,
		Kernel:        host.boot.Kernel,
		KernelRelease: kernelRelease(),
	}
}
