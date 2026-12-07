package server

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

// Handshakes counts the TLS handshakes from clients that failed on one port
// since boot, and keeps the last.
type Handshakes struct {
	Failed uint64 `json:"failed"`
	// Last is the client's address and the reason, as Go's server gives them.
	Last   string    `json:"last"`
	LastAt time.Time `json:"last_at"`
}

var (
	handshakesMu sync.Mutex
	handshakes   = map[string]Handshakes{}
)

// FailedHandshakes returns the failed handshakes on each port, named as
// ErrorLog was given them, for the node's status.
func FailedHandshakes() map[string]Handshakes {
	handshakesMu.Lock()
	defer handshakesMu.Unlock()
	return maps.Clone(handshakes)
}

// ErrorLog returns the error log for a GoHost server on the port name, such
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
	handshakes[string(name)] = Handshakes{Failed: counted.Failed + 1, Last: detail, LastAt: time.Now().UTC()}
	return len(p), nil
}
