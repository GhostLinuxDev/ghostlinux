// Package route defines the public settings and one-way updates from init to the proxy.
package route

import (
	"errors"
	"fmt"
	"time"
)

const (
	MaxRequestBytes   = 8 << 30
	MaxRequestTimeout = 3 * time.Hour
)

type Config struct {
	// Host is the hostname the node serves.
	Host string `json:"host"`
	// Redirects are the other hostnames sent to Host.
	Redirects []string `json:"redirects,omitempty"`
	// Plain indicates a port 80 listener, public for redirects or loopback for
	// Local alone.
	Plain bool `json:"plain,omitempty"`
	// Local forwards loopback events to the app on port 80.
	Local bool `json:"local,omitempty"`
}

// Limits overrides proxy defaults only for nonzero fields.
type Limits struct {
	// MaxRequestBytes is the largest request body that reaches the app.
	MaxRequestBytes int64 `json:"max_request_bytes,omitempty"`
	// RequestTimeout spans request headers through response completion.
	RequestTimeout time.Duration `json:"request_timeout,omitempty"`
}

// Target is replaced as a unit. Port zero means unavailable.
type Target struct {
	Port int `json:"port"`
	Limits
}

func (t Target) Validate() error {
	if (t.Port != 0 && (t.Port < 1024 || t.Port > 65535 || t.Port == 44678)) ||
		t.MaxRequestBytes < 0 || t.MaxRequestBytes > MaxRequestBytes ||
		(t.RequestTimeout != 0 && (t.RequestTimeout < time.Second || t.RequestTimeout > MaxRequestTimeout)) {
		return errors.New("invalid application route")
	}
	return nil
}

func (t Target) Address() string {
	if t.Port == 0 {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", t.Port)
}
