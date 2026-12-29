//go:build linux

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// kernelRelease asks the running kernel for its release, such as 7.3.7.
func kernelRelease() string {
	var name syscall.Utsname
	err := syscall.Uname(&name)
	if err != nil {
		log.Printf("GoHost manager: ask the kernel for its release: %v", err)
		return ""
	}
	release := make([]byte, 0, len(name.Release))
	for _, c := range name.Release {
		if c == 0 {
			break
		}
		release = append(release, byte(c))
	}
	return string(release)
}

// setupUpdates runs its callback after binding and before the first upload.
func setupUpdates(ctx context.Context, server *deploy.Server, tried bool) func() {
	built, err := builtRelease(builtTag)
	if err != nil {
		log.Printf("GoHost update: %v, so the node takes any release its channel names", err)
	}
	updates := &update.Client{
		Dir:     filepath.Join(releaseMount, updatesDir),
		NewHTTP: updateClient,
		Keyring: server.Keyring,
		Settings: func() settings.Node {
			node := nodeSettings.Load()
			if node == nil {
				// A node with no settings has no operator to choose for it.
				return settings.Node{UpdateChannel: settings.ChannelNone}
			}
			return *node
		},
		Booted:        update.Booted{Kernel: server.Kernel, Initramfs: server.Initramfs, Release: built},
		Try:           server.TryRelease,
		AcceptChannel: func(data []byte) error { _, err := host.call(ipc.Request{Op: ipc.OpChannel, Data: data}); return err },
	}
	server.Install = func(kernel, initramfs, manifest []byte, proof intent.Signed) error {
		q := ipc.Request{Op: ipc.OpInstall, Manifest: manifest, Signed: proof, KernelSize: len(kernel), InitramfsSize: len(initramfs)}
		if manifest == nil {
			q.Name = updates.Settings().Channel()
			var err error
			q.Manifest, err = os.ReadFile(filepath.Join(updates.Dir, "staged", "manifest.json"))
			if err != nil {
				return err
			}
		}
		_, err := host.call(q, kernel, initramfs)
		return err
	}
	server.Release = updates.Push
	server.Updates = func() any { return updates.Status() }
	// Commit trial boot files before uploads can replace them. Require API
	// readiness and, for a release, recovery of the previously running app.
	// Otherwise the next boot falls back.
	return func() {
		bootErr := server.BootError
		kept := false
		appFailed := bootErr != nil && !errors.Is(bootErr, settings.ErrNone) && !errors.Is(bootErr, deploy.ErrNoRelease)
		switch {
		case tried && appFailed:
			log.Printf("GoHost manager: the app did not start on the new release, so the node restarts on the files it had: %v", bootErr)
			events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_app_failed",
				Message: "The app did not start on the new release, so the node falls back", Attributes: events.ErrorAttributes(bootErr)})
			go func() {
				events.Flush(5 * time.Second)
				server.Restart()
			}()
			return
		case tried:
			_, err := host.call(ipc.Request{Op: ipc.OpConfirm})
			if err != nil {
				log.Printf("GoHost manager: keep the new kernel and initramfs: %v", err)
			} else {
				log.Print("GoHost manager: the new kernel and initramfs booted, and are now the current ones")
				kept = true
			}
		}
		err := updates.Open(kept)
		if err != nil {
			log.Printf("GoHost update: no automatic upgrades: %v", err)
		} else {
			go updates.Run(ctx)
		}

	}
}

// Trust public CAs plus the node's optional update CA.
func updateClient(node settings.Node) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if node.UpdateCA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(node.UpdateCA)) {
			return nil, errors.New("the update CA holds no certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: 5 * time.Minute, Transport: transport}, nil
}
