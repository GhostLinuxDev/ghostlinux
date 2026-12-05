// Package settings is what a node is told about itself: the app it runs, how
// it is reached, its name and where its logs go. An image holds none of
// this. ghost enrol sends it, signed, with the node's certificate, and the
// node keeps it on its boot disk.
package settings

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

// MaxSize bounds the encoded settings. The CA certificates are the bulk.
const MaxSize = 32 << 10

// ErrNone means the node has not been given its settings yet.
var ErrNone = errors.New("this node has no settings; run ghost enrol")

// Node is one node's settings.
type Node struct {
	Schema int `json:"schema"`
	// App is the name of the service the node accepts releases for. It is
	// fixed once set: a node changes app by being wiped.
	App string `json:"app"`
	// HTTPS is the hostname or IPv4 address the node serves to the public. A
	// hostname gets a Let's Encrypt certificate. It is empty on an app node.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom lists more hostnames that reach the node. Each gets a
	// Let's Encrypt certificate, and every request for one is redirected to
	// HTTPS, which must be a hostname.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// Ingress makes this an app node, which accepts requests only from
	// clients holding a certificate signed by IngressCA, in PEM.
	Ingress   bool   `json:"ingress,omitempty"`
	IngressCA string `json:"ingress_ca,omitempty"`
	// Name is the Linux hostname, and the node's name on its events.
	Name string `json:"name,omitempty"`
	// LogURL is where GoHost posts its own events, which it prints in any
	// case. LogKey is its bearer token there, for the source LogSource, and
	// LogCA, in PEM, the private CA that signed its certificate. All may be
	// empty.
	LogURL string `json:"log_url,omitempty"`
	LogKey string `json:"log_key,omitempty"`
	LogCA  string `json:"log_ca,omitempty"`
	// Private is the node's address on a private network, with the size of
	// that network, such as 10.131.0.7/16. GoHost gives it to the node's
	// second network card. It may be empty.
	Private string `json:"private,omitempty"`
	// Debug logs every request and lists the node's volumes at boot.
	Debug bool `json:"debug,omitempty"`
}

// ParsePrivate reads a private address as settings hold it. The address must
// be a host's in one of the IPv4 ranges kept for private networks, so that a
// public address put here by mistake is refused.
func ParsePrivate(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 8 || prefix.Bits() > 30 {
		return netip.Prefix{}, errors.New("the private address must look like 10.131.0.7/16: an IPv4 address in a private range, with its network's size")
	}
	// The first address of a network names it, and the last is for broadcast.
	network := prefix.Masked()
	last := net.IP(network.Addr().AsSlice())
	for i, bits := range net.CIDRMask(prefix.Bits(), 32) {
		last[i] |= ^bits
	}
	if prefix.Addr() == network.Addr() || net.IP(prefix.Addr().AsSlice()).Equal(last) {
		return netip.Prefix{}, fmt.Errorf("the private address %s is its network's own address or its broadcast address, not a host's", prefix.Addr())
	}
	return prefix, nil
}

var (
	appName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	nodeName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	hostname = regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`)
	logURL   = regexp.MustCompile(`^https?://[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?(:[0-9]{1,5})?$`)
	logKey   = regexp.MustCompile(`^[!-~]{1,512}$`)
)

// Encode returns the settings as they are signed, sent and stored.
func (n Node) Encode() ([]byte, error) {
	n.Schema = 1
	err := n.check()
	if err != nil {
		return nil, err
	}
	return json.Marshal(n)
}

// Parse reads encoded settings and checks them.
func Parse(data []byte) (Node, error) {
	var node Node
	if len(data) > MaxSize {
		return node, errors.New("node settings are too large")
	}
	err := json.Unmarshal(data, &node)
	if err != nil {
		return node, errors.New("node settings are not valid JSON")
	}
	if node.Schema != 1 {
		return node, errors.New("node settings are not schema 1")
	}
	return node, node.check()
}

// Load reads the settings a node stored at path. It returns ErrNone when
// there are none.
func Load(path string) (Node, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Node{}, ErrNone
	}
	if err != nil {
		return Node{}, err
	}
	return Parse(data)
}

// gohostEnding ends the source of GoHost's own events. No app's name may end
// with it, or the two could share a source.
const gohostEnding = ".gohost"

// LogSource is the source of GoHost's own events on the node.
func (n Node) LogSource() string {
	return n.App + gohostEnding
}

func (n Node) check() error {
	if !appName.MatchString(n.App) {
		return errors.New("node settings need a valid app name")
	}
	if strings.HasSuffix(n.App, gohostEnding) {
		return fmt.Errorf("an app's name may not end with %s", gohostEnding)
	}
	switch {
	case n.Ingress && n.HTTPS != "":
		return errors.New("an app node behind ingress serves no public address")
	case n.Ingress:
		if !validCA(n.IngressCA) {
			return errors.New("an app node needs the ingress CA's certificate")
		}
	case n.IngressCA != "":
		return errors.New("only an app node takes an ingress CA")
	case net.ParseIP(n.HTTPS) != nil:
		if net.ParseIP(n.HTTPS).To4() == nil {
			return errors.New("the public address must be IPv4 or a hostname")
		}
	case !hostname.MatchString(n.HTTPS):
		return fmt.Errorf("the public address %q is not a hostname or an IPv4 address", n.HTTPS)
	}
	err := n.checkRedirects()
	if err != nil {
		return err
	}
	if n.Name != "" && !nodeName.MatchString(n.Name) {
		return errors.New("the node name must be a DNS label of up to 63 characters")
	}
	if n.Private != "" {
		_, err := ParsePrivate(n.Private)
		if err != nil {
			return err
		}
	}
	if n.LogURL == "" {
		if n.LogKey != "" || n.LogCA != "" {
			return errors.New("a log key or CA needs a log URL")
		}
		return nil
	}
	if !logURL.MatchString(n.LogURL) {
		return errors.New("the log URL must look like https://logs.example.com")
	}
	if n.LogKey != "" && !logKey.MatchString(n.LogKey) {
		return errors.New("the log key must be one line of printable characters")
	}
	if n.LogCA != "" && !validCA(n.LogCA) {
		return errors.New("the log CA is not a PEM certificate")
	}
	return nil
}

// MaxRedirects is how many hostnames a node redirects to its own.
const MaxRedirects = 8

func (n Node) checkRedirects() error {
	if len(n.RedirectFrom) == 0 {
		return nil
	}
	if n.Ingress || net.ParseIP(n.HTTPS) != nil {
		return errors.New("only a node whose public address is a hostname redirects other hostnames to it")
	}
	if len(n.RedirectFrom) > MaxRedirects {
		return fmt.Errorf("a node redirects at most %d hostnames", MaxRedirects)
	}
	seen := map[string]bool{strings.ToLower(n.HTTPS): true}
	for _, name := range n.RedirectFrom {
		if !hostname.MatchString(name) || net.ParseIP(name) != nil {
			return fmt.Errorf("the hostname to redirect %q is not a hostname", name)
		}
		if seen[strings.ToLower(name)] {
			return fmt.Errorf("the hostname to redirect %q is the public address or is listed twice", name)
		}
		seen[strings.ToLower(name)] = true
	}
	return nil
}

func validCA(pem string) bool {
	return x509.NewCertPool().AppendCertsFromPEM([]byte(pem))
}
