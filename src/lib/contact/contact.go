// Package contact is the one point of contact between GoHost, PID 1, and the
// proxy, the process that serves ports 443 and 80. It is the only package
// both import that says how they talk. GoHost opens the ports, starts the
// proxy as a user of its own in an empty root, and passes it the ports and a
// pair of pipes. A node has no Unix sockets, so the pipes carry one JSON
// message to a line.
//
// GoHost tells the proxy its config and where the active release listens.
// The proxy asks GoHost for each connection's certificate and for each
// signature that proves it holds the key, which never leaves GoHost, and
// passes back its events, the handshakes that failed and which releases have
// finished their requests.
package contact

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
)

// Version is the version of these messages. GoHost sends it in Config, and
// a proxy built for another refuses to start, so the two never misread each
// other. Change it with any change a proxy of the last version would
// misread.
const Version = 1

// The file descriptors the proxy finds its pipes and ports at.
const (
	// Commands carries GoHost's messages to the proxy.
	Commands = 3
	// Reports carries the proxy's messages to GoHost.
	Reports = 4
	// HTTPS is port 443.
	HTTPS = 5
	// PlainHTTP is port 80, when Config.Plain says GoHost passed it.
	PlainHTTP = 6
)

// The messages GoHost sends the proxy.
const (
	// OpConfig is the first message, and carries Config.
	OpConfig = "config"
	// OpRoute carries the Address of the active release, or none, and the
	// Limits that release asked for.
	OpRoute = "route"
	// OpCertificate answers OpGetCertificate with Chain and Key.
	OpCertificate = "certificate"
	// OpSignature answers OpSign with Signature.
	OpSignature = "signature"
)

// The messages the proxy sends GoHost.
const (
	// OpGetCertificate asks for the certificate for Hello.
	OpGetCertificate = "get_certificate"
	// OpSign asks for Key's signature of Digest.
	OpSign = "sign"
	// OpDrained says no request is left with Address.
	OpDrained = "drained"
	// OpEvent carries an Event for GoHost to send.
	OpEvent = "event"
	// OpHandshakes carries the failed handshakes since the proxy started.
	OpHandshakes = "handshakes"
)

// MaxMessage bounds one message, in either direction. A longer line ends the
// conversation, so a proxy that has been taken over cannot make GoHost hold
// a message of any size.
const MaxMessage = 64 << 10

// writeTimeout bounds how long a message may take to send. GoHost's end of
// a pipe supports deadlines, so a proxy that stops reading cannot hold
// GoHost up for longer: the send fails, and GoHost restarts the proxy.
const writeTimeout = 5 * time.Second

// Config is what the proxy serves, from the node's settings.
type Config struct {
	// Version is the Version of the GoHost that sent it.
	Version int `json:"version"`
	// Host is the hostname or IP address the node serves.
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

// Hello is what GoHost needs of a TLS ClientHello to choose a certificate.
type Hello struct {
	ServerName        string                `json:"server_name,omitempty"`
	SupportedProtos   []string              `json:"protos,omitempty"`
	CipherSuites      []uint16              `json:"cipher_suites,omitempty"`
	SignatureSchemes  []tls.SignatureScheme `json:"signature_schemes,omitempty"`
	SupportedCurves   []tls.CurveID         `json:"curves,omitempty"`
	SupportedPoints   []uint8               `json:"points,omitempty"`
	SupportedVersions []uint16              `json:"versions,omitempty"`
}

// HelloOf returns what GoHost needs of hello.
func HelloOf(hello *tls.ClientHelloInfo) *Hello {
	return &Hello{
		ServerName:        hello.ServerName,
		SupportedProtos:   hello.SupportedProtos,
		CipherSuites:      hello.CipherSuites,
		SignatureSchemes:  hello.SignatureSchemes,
		SupportedCurves:   hello.SupportedCurves,
		SupportedPoints:   hello.SupportedPoints,
		SupportedVersions: hello.SupportedVersions,
	}
}

// Info returns h as a ClientHelloInfo, with no connection.
func (h *Hello) Info() *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        h.ServerName,
		SupportedProtos:   h.SupportedProtos,
		CipherSuites:      h.CipherSuites,
		SignatureSchemes:  h.SignatureSchemes,
		SupportedCurves:   h.SupportedCurves,
		SupportedPoints:   h.SupportedPoints,
		SupportedVersions: h.SupportedVersions,
	}
}

// Levels of an Event, as GoHost's events have them.
const (
	LevelError = 1
	LevelWarn  = 10
	LevelInfo  = 20
)

// Event is one of the proxy's events. GoHost adds where and when, and sends
// it as one of its own.
type Event struct {
	Level      int                        `json:"level"`
	Event      string                     `json:"event"`
	Message    string                     `json:"message"`
	Status     int                        `json:"status,omitempty"`
	URL        string                     `json:"url,omitempty"`
	Attributes map[string]json.RawMessage `json:"attributes,omitempty"`
}

// Attributes encodes values for an Event, leaving out any that cannot be.
func Attributes(values map[string]any) map[string]json.RawMessage {
	encoded := make(map[string]json.RawMessage, len(values))
	for name, value := range values {
		data, err := json.Marshal(value)
		if err == nil {
			encoded[name] = data
		}
	}
	return encoded
}

// Message is one line on a pipe. Op says which fields it uses.
type Message struct {
	Op string `json:"op"`
	// ID pairs a request with its answer.
	ID    uint64 `json:"id,omitempty"`
	Error string `json:"error,omitempty"`

	Config  *Config `json:"config,omitempty"`
	Address string  `json:"address,omitempty"`
	Limits  Limits  `json:"limits,omitzero"`

	Hello *Hello `json:"hello,omitempty"`
	// Chain is a certificate chain, leaf first, in DER.
	Chain [][]byte `json:"chain,omitempty"`
	// Key names a private key GoHost holds.
	Key string `json:"key,omitempty"`

	Digest []byte      `json:"digest,omitempty"`
	Hash   crypto.Hash `json:"hash,omitempty"`
	// PSS asks for an RSA-PSS signature with SaltLength.
	PSS        bool   `json:"pss,omitempty"`
	SaltLength int    `json:"salt_length,omitempty"`
	Signature  []byte `json:"signature,omitempty"`

	Event      *Event                      `json:"event,omitempty"`
	Handshakes map[string]handshakes.Count `json:"handshakes,omitempty"`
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

// ErrClosed is returned once a pipe's other end has gone.
var ErrClosed = errors.New("the other end of the pipe has gone")

// Pipe sends and receives messages. Any number of goroutines may send, and
// one receives.
type Pipe struct {
	mu      sync.Mutex
	out     io.Writer
	scanner *bufio.Scanner
}

// NewPipe returns a Pipe that reads messages from in and writes them to out.
func NewPipe(in io.Reader, out io.Writer) *Pipe {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), MaxMessage)
	return &Pipe{out: out, scanner: scanner}
}

// Send writes m.
func (p *Pipe) Send(m Message) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(line) >= MaxMessage {
		return fmt.Errorf("a %s message of %d bytes is too long to send", m.Op, len(line))
	}
	line = append(line, '\n')
	p.mu.Lock()
	defer p.mu.Unlock()
	deadline, ok := p.out.(interface{ SetWriteDeadline(time.Time) error })
	if ok {
		// A pipe that has no deadlines refuses, and is written without one.
		_ = deadline.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	_, err = p.out.Write(line)
	return err
}

// Receive reads the next message.
func (p *Pipe) Receive() (Message, error) {
	if !p.scanner.Scan() {
		err := p.scanner.Err()
		if err == nil {
			err = ErrClosed
		}
		return Message{}, err
	}
	var m Message
	err := json.Unmarshal(p.scanner.Bytes(), &m)
	if err != nil {
		return Message{}, fmt.Errorf("read a message: %w", err)
	}
	return m, nil
}
