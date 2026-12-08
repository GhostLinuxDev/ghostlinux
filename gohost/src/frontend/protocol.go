// Package frontend serves ports 443 and 80 in a process of their own. GoHost,
// PID 1, opens the ports and starts the frontend with them, as a user of its
// own, in an empty root, with no capabilities. The frontend terminates TLS,
// guards and proxies requests to the app, and so holds what a client can
// reach; GoHost keeps the keys, the releases and the deploy API.
//
// The two talk over a pair of pipes, since a node has no Unix sockets, one
// JSON message to a line. GoHost tells the frontend its settings and where
// the active release listens. The frontend asks GoHost for each connection's
// certificate and for each signature that proves it holds the key, which
// never leaves GoHost, and passes back its events, the handshakes that failed
// and which releases have finished their requests.
package frontend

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

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
)

// The messages GoHost sends the frontend.
const (
	// opConfig is the first message, and carries Config.
	opConfig = "config"
	// opRoute carries the Address of the active release, or none.
	opRoute = "route"
	// opCertificate answers opGetCertificate with Chain and Key.
	opCertificate = "certificate"
	// opSignature answers opSign with Signature.
	opSignature = "signature"
)

// The messages the frontend sends GoHost.
const (
	// opGetCertificate asks for the certificate for Hello.
	opGetCertificate = "get_certificate"
	// opSign asks for Key's signature of Digest.
	opSign = "sign"
	// opDrained says no request is left with Address.
	opDrained = "drained"
	// opEvent carries an Event for GoHost to send.
	opEvent = "event"
	// opHandshakes carries the failed handshakes since the frontend started.
	opHandshakes = "handshakes"
)

// maxMessage bounds one message, in either direction. A longer line ends the
// conversation, so a frontend that has been taken over cannot make GoHost
// hold a message of any size.
const maxMessage = 64 << 10

// writeTimeout bounds how long a message may take to send. GoHost's end of
// a pipe supports deadlines, so a frontend that stops reading cannot hold
// GoHost up for longer: the send fails, and GoHost restarts the frontend.
const writeTimeout = 5 * time.Second

// Config is what the frontend serves, from the node's settings.
type Config struct {
	// Host is the hostname or IP address the node serves.
	Host string `json:"host"`
	// Redirects are the other hostnames sent to Host.
	Redirects []string `json:"redirects,omitempty"`
	// Ingress is set on an app node, which accepts only ingress, over mTLS,
	// with a certificate signed by IngressCA.
	Ingress   bool   `json:"ingress,omitempty"`
	IngressCA string `json:"ingress_ca,omitempty"`
	// Plain is set when GoHost passed a listener for port 80, which
	// redirects to HTTPS.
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

func helloOf(hello *tls.ClientHelloInfo) *Hello {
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

func (h *Hello) info() *tls.ClientHelloInfo {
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

// message is one line on a pipe. Op says which fields it uses.
type message struct {
	Op string `json:"op"`
	// ID pairs a request with its answer.
	ID    uint64 `json:"id,omitempty"`
	Error string `json:"error,omitempty"`

	Config  *Config `json:"config,omitempty"`
	Address string  `json:"address,omitempty"`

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

	Event      *events.Event                `json:"event,omitempty"`
	Handshakes map[string]server.Handshakes `json:"handshakes,omitempty"`
}

// errClosed is returned once a pipe's other end has gone.
var errClosed = errors.New("the other end of the pipe has gone")

// pipe sends and receives messages. Any number of goroutines may send, and
// one receives.
type pipe struct {
	mu      sync.Mutex
	out     io.Writer
	scanner *bufio.Scanner
}

func newPipe(in io.Reader, out io.Writer) *pipe {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxMessage)
	return &pipe{out: out, scanner: scanner}
}

func (p *pipe) send(m message) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(line) >= maxMessage {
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

func (p *pipe) receive() (message, error) {
	if !p.scanner.Scan() {
		err := p.scanner.Err()
		if err == nil {
			err = errClosed
		}
		return message{}, err
	}
	var m message
	err := json.Unmarshal(p.scanner.Bytes(), &m)
	if err != nil {
		return message{}, fmt.Errorf("read a message: %w", err)
	}
	return m, nil
}
