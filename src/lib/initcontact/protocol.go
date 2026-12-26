// Package initcontact is the bounded, private manager-to-init protocol.
// There is one outstanding request. Only install carries a binary tail.
package initcontact

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const (
	Version    = 2
	MaxMessage = 2 << 20
	MaxImage   = 32 << 20
)

type Request struct {
	Op                        string
	ID                        uint64 `json:",omitempty"`
	Service, Release, Volume  string
	Helpers                   []string
	Config                    []byte
	Name, Private, Version    string
	Debug, Candidate          bool
	Limits                    route.Limits
	Web                       route.Config
	Data, Manifest            []byte
	Signed                    intent.Signed
	KernelSize, InitramfsSize int
}

// Spec identifies the exact workload to adopt after a manager restart.
func (q Request) Spec() [32]byte {
	data, _ := json.Marshal(struct {
		Service, Release, Volume string
		Helpers                  []string
		Config                   []byte
	}{q.Service, q.Release, q.Volume, q.Helpers, q.Config})
	return sha256.Sum256(data)
}

type Process struct {
	Spec             [32]byte
	ID               uint64
	Service, Release string
	Port             int
}

type Boot struct {
	Started, Mounted                time.Duration
	Protocol                        int
	Tried                           bool
	GoHost, Kernel, Initramfs, IPv4 string
	Active                          uint64 // Supervisor ID, zero when unavailable.
	Processes                       []Process
}

type Message struct {
	Error   string   `json:",omitempty"`
	Boot    *Boot    `json:",omitempty"`
	Process *Process `json:",omitempty"`
	// ID identifies unsolicited output or exit reports.
	ID         uint64 `json:",omitempty"`
	Output     []byte `json:",omitempty"`
	Data       []byte `json:",omitempty"`
	Size, Free int64
}

type Writer struct {
	mu  sync.Mutex
	Out io.Writer
}

func (w *Writer) Send(v any, tail ...[]byte) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) >= MaxMessage {
		return errors.New("message too large")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if d, ok := w.Out.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err = w.Out.Write(append(data, '\n')); err != nil {
		return err
	}
	for _, part := range tail {
		if _, err = w.Out.Write(part); err != nil {
			return err
		}
	}
	return nil
}

func Read(r *bufio.Reader, v any) error {
	var line []byte
	for {
		b, err := r.ReadSlice('\n')
		if len(line)+len(b) > MaxMessage {
			return errors.New("message too large")
		}
		line = append(line, b...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(line, v)
	}
}
