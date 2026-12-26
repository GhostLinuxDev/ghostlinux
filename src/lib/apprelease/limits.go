package apprelease

import (
	"errors"
	"fmt"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const (
	KindService         = "service"
	KindHelper          = "helper"
	DefaultReleaseBytes = 64 << 20
)

// CheckVolume checks the volume a deploy intent names for a store of kind:
// the name the host's provider gave the volume, which is the serial number
// of its disk. A helper never runs, and uses the volume of the app that
// runs it.
func CheckVolume(kind, volume string) error {
	if volume == "" {
		return nil
	}
	if kind == KindHelper {
		return errors.New("a helper names no volume: it uses the volume of the app that runs it")
	}
	if !ValidName(volume) {
		return errors.New("volume must be the name of an attached volume: letters, digits, dots, hyphens and underscores")
	}
	return nil
}

// The most an app's release may ask for in place of the proxy's limits on a
// request. A node gives a release no more than these whatever it signs.
const (
	MaxRequestBytes   = route.MaxRequestBytes
	MaxRequestTimeout = route.MaxRequestTimeout
)

// AppLimits checks the limits on a request that a manifest of kind asks
// for, as it writes them, and returns them. Only the app's may ask for any:
// no request reaches a background service or a helper. Zero and "" ask for none.
func AppLimits(kind string, maxBytes int64, timeout string) (route.Limits, error) {
	if maxBytes == 0 && timeout == "" {
		return route.Limits{}, nil
	}
	if kind != "" {
		return route.Limits{}, errors.New("only an app's release may set max_request_bytes or request_timeout")
	}
	if maxBytes < 0 || maxBytes > MaxRequestBytes {
		return route.Limits{}, fmt.Errorf("max_request_bytes must be at most %d", int64(MaxRequestBytes))
	}
	limits := route.Limits{MaxRequestBytes: maxBytes}
	if timeout != "" {
		length, err := time.ParseDuration(timeout)
		if err != nil || length < time.Second || length > MaxRequestTimeout {
			return route.Limits{}, fmt.Errorf("request_timeout must be between 1s and %s", MaxRequestTimeout)
		}
		limits.RequestTimeout = length
	}
	return limits, nil
}

// MaxReleaseMB is the most a release may ask for, in MiB, in place of a
// node's limit on the size of its executable. It is generous, as raising it
// takes a new GoHost on every node. The node grows its boot disk to fill the
// disk, which keeps a few releases of each app.
const MaxReleaseMB = 500

// ReleaseLimit checks the limit on its executable's size, in MiB, that a
// manifest asks for, and returns the limit that applies, in bytes: the one
// it asks for, or the node's own when it asks for none.
func ReleaseLimit(mb int64) (int64, error) {
	if mb < 0 || mb > MaxReleaseMB {
		return 0, fmt.Errorf("max_release_mb must be a number of MiB up to %d", MaxReleaseMB)
	}
	if mb != 0 {
		return mb << 20, nil
	}
	return DefaultReleaseBytes, nil
}

// MaxHelpers is how many helpers an app release may list.
const MaxHelpers = 8

// CheckHelpers checks the helpers a manifest of kind lists. Only the app's
// may list any: a background service or a helper runs none.
func CheckHelpers(kind string, helpers []string) error {
	if len(helpers) == 0 {
		return nil
	}
	if kind != "" {
		return errors.New("only the node's app may list helpers")
	}
	if len(helpers) > MaxHelpers {
		return fmt.Errorf("a release may list at most %d helpers", MaxHelpers)
	}
	seen := map[string]bool{}
	for _, name := range helpers {
		if !ValidName(name) || seen[name] {
			return errors.New("the manifest's helpers must be the names of helpers, each listed once")
		}
		seen[name] = true
	}
	return nil
}
