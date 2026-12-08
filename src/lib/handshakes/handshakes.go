// Package handshakes counts the TLS handshakes that fail on a server's port,
// in place of logging each, for the node's status. GoHost's deploy API and
// the proxy both use it.
package handshakes

import (
	"log"
	"maps"
	"strings"
	"sync"
	"time"
)

// handshakePrefix starts the line Go's server writes for a failed handshake.
const handshakePrefix = "http: TLS handshake error from "

// maxHandshakeDetail bounds the last failure kept, whose text a client can
// partly choose, such as the server name it asked for.
const maxHandshakeDetail = 200

// Count counts the TLS handshakes from clients that failed on one port
// since the process started, and keeps the last.
type Count struct {
	Failed uint64 `json:"failed"`
	// Last is the client's address and the reason, as Go's server gives them.
	Last   string    `json:"last"`
	LastAt time.Time `json:"last_at"`
}

var (
	handshakesMu sync.Mutex
	handshakes   = map[string]Count{}
)

// Failed returns the failed handshakes on each port, named as ErrorLog was
// given them, for the node's status.
func Failed() map[string]Count {
	handshakesMu.Lock()
	defer handshakesMu.Unlock()
	return maps.Clone(handshakes)
}

// ErrorLog returns the error log for a server on the port name, such
// as "https". Go's server writes a line for every TLS handshake that fails,
// which on a public port is mostly scanners and clients that gave up. Those
// are counted for the node's status and not logged. Every other line is
// logged as it is.
func ErrorLog(name string) *log.Logger {
	return log.New(handshakeCounter(name), "", 0)
}

type handshakeCounter string

func (name handshakeCounter) Write(p []byte) (int, error) {
	line := strings.TrimSuffix(string(p), "\n")
	detail, ok := strings.CutPrefix(line, handshakePrefix)
	if !ok {
		log.Print(line)
		return len(p), nil
	}
	if len(detail) > maxHandshakeDetail {
		detail = detail[:maxHandshakeDetail]
	}
	handshakesMu.Lock()
	defer handshakesMu.Unlock()
	counted := handshakes[string(name)]
	handshakes[string(name)] = Count{Failed: counted.Failed + 1, Last: detail, LastAt: time.Now().UTC()}
	return len(p), nil
}
