// Package initcontact is the bounded, private manager-to-init protocol.
// There is one outstanding request. Only install carries a binary tail.
package initcontact

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	// The manager waits for one reply at a time. Allow enough time for
	// init to sync the two boot files after receiving an install.
	ReplyTimeout = 45 * time.Second
	writeTimeout = 15 * time.Second
)

// Operation names are shared by the manager and init. The wire format is
// newline-delimited JSON followed, for install only, by kernel and initramfs.
const (
	OpBoot      = "boot"
	OpStart     = "start"
	OpConfigure = "configure"
	OpActivate  = "activate"
	OpStop      = "stop"
	OpSpace     = "space"
	OpRestart   = "restart"
	OpConfirm   = "confirm"
	OpKeys      = "keys"
	OpRotate    = "rotate"
	OpOffer     = "offer"
	OpClaim     = "claim"
	OpNonce     = "nonce"
	OpRoots     = "roots"
	OpChannel   = "channel"
	OpInstall   = "install"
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
	Started, Mounted          time.Duration
	Protocol                  int
	Tried                     bool
	GoHost, Kernel, Initramfs string
	Active                    uint64 // Supervisor ID, zero when unavailable.
	Processes                 []Process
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

// Send holds the lock across both the header and any binary payload.
func (w *Writer) Send(v any, tail ...[]byte) error {
	q, request := v.(Request)
	if request && q.Op == OpInstall {
		if !q.validSizes() || len(tail) != 2 || len(tail[0]) != q.KernelSize || len(tail[1]) != q.InitramfsSize {
			return ErrImageFrame
		}
	} else if len(tail) != 0 {
		return ErrImageFrame
	}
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
		_ = d.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	if err = writeFull(w.Out, append(data, '\n')); err != nil {
		return err
	}
	for _, part := range tail {
		if err = writeFull(w.Out, part); err != nil {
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

func writeFull(out io.Writer, data []byte) error {
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// ErrImageFrame requires closing the session. The binary tail may still
// contain bytes that would be mistaken for a new request.
var ErrImageFrame = errors.New("invalid install payload")

func (q Request) validSizes() bool {
	return q.KernelSize > 0 && q.KernelSize <= MaxImage && q.InitramfsSize > 0 && q.InitramfsSize <= MaxImage
}

// ReadImages consumes exactly the binary tail from the same buffered
// reader as the request. The caller still authorizes the pair before use.
func (q Request) ReadImages(in io.Reader) (kernel, initramfs []byte, err error) {
	if q.Op != OpInstall || !q.validSizes() {
		return nil, nil, ErrImageFrame
	}
	kernel = make([]byte, q.KernelSize)
	if _, err = io.ReadFull(in, kernel); err != nil {
		return nil, nil, fmt.Errorf("%w: kernel: %w", ErrImageFrame, err)
	}
	initramfs = make([]byte, q.InitramfsSize)
	if _, err = io.ReadFull(in, initramfs); err != nil {
		return nil, nil, fmt.Errorf("%w: initramfs: %w", ErrImageFrame, err)
	}
	return kernel, initramfs, nil
}
