// Package route defines the public settings and one-way routing file.
package route

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	File              = "route.json"
	Directory         = "/run/routing"
	MaxRequestBytes   = 8 << 30
	MaxRequestTimeout = 3 * time.Hour
)

type Config struct {
	// Host is the hostname the node serves.
	Host string `json:"host"`
	// Redirects are the other hostnames sent to Host.
	Redirects []string `json:"redirects,omitempty"`
	// Plain is set when GoHost passed a listener for port 80, which
	// redirects to HTTPS. GoHost opens it to the public only when the
	// node's settings ask, and on loopback alone for Local.
	Plain bool `json:"plain,omitempty"`
	// Local is set on a node whose log URL is http://127.0.0.1. Port 80
	// then passes requests from the node itself, GoHost's events, to the
	// app.
	Local bool `json:"local,omitempty"`
}

// Limits are the limits on a request that an app's release asked for in
// place of the proxy's own. A zero field leaves the proxy's limit as it is.
type Limits struct {
	// MaxRequestBytes is the largest request body that reaches the app.
	MaxRequestBytes int64 `json:"max_request_bytes,omitempty"`
	// RequestTimeout is how long a whole request may take, from the arrival
	// of its headers to the end of its response.
	RequestTimeout time.Duration `json:"request_timeout,omitempty"`
}

// Target is replaced as a unit. Port zero means unavailable.
type Target struct {
	Port int `json:"port"`
	Limits
}

func (t Target) check() error {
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

func (t Target) Publish(dir string) error {
	if err := t.check(); err != nil {
		return err
	}
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".route-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0644)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, File))
}

func Read(dir string) (Target, error) {
	f, err := os.OpenFile(filepath.Join(dir, File), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Target{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Target{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1024 {
		return Target{}, errors.New("invalid route file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(data) > 1024 {
		return Target{}, errors.New("cannot read route file")
	}
	var t Target
	if err := json.Unmarshal(data, &t); err != nil {
		return Target{}, err
	}
	if err := t.check(); err != nil {
		return Target{}, err
	}
	return t, nil
}
