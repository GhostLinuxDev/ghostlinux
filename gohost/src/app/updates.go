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
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// bootLoaderSource holds the grub.cfg and GRUB modules GoHost carries.
const bootLoaderSource = "/grub"

// triedRelease reports whether GRUB booted a new kernel and initramfs once,
// from gohost.try=release on the kernel command line.
func triedRelease() bool {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log.Printf("GoHost init: read the kernel command line: %v", err)
		return false
	}
	for _, field := range strings.Fields(string(cmdline)) {
		if field == "gohost.try="+intent.ComponentRelease {
			log.Print("GoHost init: GRUB booted the new kernel and initramfs once")
			return true
		}
	}
	return false
}

type system struct{ gohost, initramfs, kernel, release string }

// bootedSystem names what the node is running, for its status: the SHA-256
// of GoHost's own executable, and of the kernel and initramfs on the disk
// that this boot started from, the new ones when tried. It must run before
// the deploy API, which can replace them.
func bootedSystem(tried bool) system {
	gohost, err := storage.HashFile("/init")
	if err != nil {
		log.Printf("GoHost init: read GoHost's executable: %v", err)
	}
	kernel, initramfs, err := deploy.Booted(bootdisk.Root, tried)
	if err != nil {
		log.Printf("GoHost init: read %v", err)
	}
	if gohost != "" && builtTag != "" {
		log.Printf("GoHost init: running GoHost %s, built at %s", gohost, builtTag)
	} else if gohost != "" {
		log.Printf("GoHost init: running GoHost %s", gohost)
	}
	release := kernelRelease()
	if kernel != "" {
		log.Printf("GoHost init: booted kernel %s %s", release, kernel)
	}
	return system{gohost, initramfs, kernel, release}
}

// kernelRelease asks the running kernel for its release, such as 7.3.7.
func kernelRelease() string {
	var name syscall.Utsname
	err := syscall.Uname(&name)
	if err != nil {
		log.Printf("GoHost init: ask the kernel for its release: %v", err)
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

// setupUpdates wires upgrades before serving requests. The callback runs
// once the API listens, before it accepts the first upload.
func setupUpdates(ctx context.Context, store *deploy.Server, tried bool) func() {
	built, err := builtRelease(builtTag)
	if err != nil {
		log.Printf("GoHost update: %v, so the node takes any release its channel names", err)
	}
	updates := &update.Client{
		Dir:     filepath.Join(bootdisk.Root, updatesDir),
		NewHTTP: updateClient,
		Keyring: store.Keyring,
		Settings: func() settings.Node {
			node := nodeSettings.Load()
			if node == nil {
				// A node with no settings has no operator to choose for it.
				return settings.Node{UpdateChannel: settings.ChannelNone}
			}
			return *node
		},
		Booted: update.Booted{Kernel: store.Kernel, Initramfs: store.Initramfs, Release: built},
		Try:    store.TryRelease,
	}
	store.Release = updates.Push
	store.Updates = func() any { return updates.Status() }
	// A node that reaches its deploy API on a new file keeps it, before the
	// API takes an upload that could replace that file. One that does not
	// runs its current files at the next boot. A release is kept only if
	// the app that ran before runs again on it, too.
	return func() {
		bootErr := store.BootError
		kept := false
		appFailed := bootErr != nil && !errors.Is(bootErr, settings.ErrNone) && !errors.Is(bootErr, deploy.ErrNoRelease)
		switch {
		case tried && appFailed:
			log.Printf("GoHost init: the app did not start on the new release, so the node restarts on the files it had: %v", bootErr)
			events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_app_failed",
				Message: "The app did not start on the new release, so the node falls back", Attributes: events.ErrorAttributes(bootErr)})
			go func() {
				events.Flush(5 * time.Second)
				store.Restart()
			}()
			return
		case tried:
			err := store.ConfirmTry()
			if err != nil {
				log.Printf("GoHost init: keep the new kernel and initramfs: %v", err)
			} else {
				log.Print("GoHost init: the new kernel and initramfs booted, and are now the current ones")
				kept = true
			}
		}
		err := updates.Open(kept)
		if err != nil {
			log.Printf("GoHost update: no automatic upgrades: %v", err)
		} else {
			go updates.Run(ctx)
		}
		err = store.InstallBootLoader(bootLoaderSource)
		if err != nil {
			log.Printf("GoHost init: install GRUB's files: %v", err)
		}
	}
}

// updateClient returns the HTTP client the update client fetches with: the
// public CAs, and the node's update CA if its settings give one.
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
