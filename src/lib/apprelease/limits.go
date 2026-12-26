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

// CheckVolume validates volume names. Helpers share the app's volume.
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

// Signed overrides cannot exceed these node limits.
const (
	MaxRequestBytes   = route.MaxRequestBytes
	MaxRequestTimeout = route.MaxRequestTimeout
)

// AppLimits validates app-only overrides. Zero and "" keep proxy defaults.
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

// MaxReleaseMB caps executable MiB. Raising it requires updating all nodes.
const MaxReleaseMB = 500

// ReleaseLimit validates the MiB override and returns the effective limit in
// bytes, defaulting to the node's limit.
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

// CheckHelpers validates the list and permits helpers only for apps.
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
