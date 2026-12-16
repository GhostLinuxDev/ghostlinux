// Package settings is what a node is told about itself: the app it runs, how
// it is reached, its name and where its logs go. An image holds none of
// this. ghost enrol sends it, signed, with the node's certificate, and the
// node keeps it on its boot disk.
package settings

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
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
	// hostname gets a Let's Encrypt certificate.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom lists more hostnames that reach the node. Each gets a
	// Let's Encrypt certificate, and every request for one is redirected to
	// HTTPS, which must be a hostname.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// RedirectPort80 opens port 80 to the public, to redirect plain HTTP
	// requests to HTTPS. Let's Encrypt checks names on port 443, so a new
	// site has no need of it: it is for a site with old http:// links.
	RedirectPort80 bool `json:"redirect_port_80,omitempty"`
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
	// RelaxLimits lifts the deploy API's limits on how many connections an
	// address may open and how many requests a key may send, and its bans
	// for failed handshakes. It is for the checks, which reach a node from
	// one address many times a minute: leave it unset on a real node.
	RelaxLimits bool `json:"relax_limits,omitempty"`
	// DeployFrom lists the IPv4 addresses and networks, such as 203.0.113.7
	// or 198.51.100.0/24, that may connect to the deploy API. The node resets
	// a connection from any other address before its TLS handshake. With
	// none, any address may connect, and its key decides.
	DeployFrom []string `json:"deploy_from,omitempty"`
	// UpdateChannel is the channel of the project's releases the node
	// follows: stable, the default, testing, or none for no automatic
	// upgrades.
	UpdateChannel string `json:"update_channel,omitempty"`
	// UpdateWindow is when the node may restart into a new release, as a
	// day and a time in UTC, such as "tue 03:00" each week, or "daily
	// 03:00" each day. It lasts windowLength. With none, the node takes a
	// weekly night-time slot from its name.
	UpdateWindow string `json:"update_window,omitempty"`
	// UpdateURLs are where the node fetches releases from, tried in order,
	// each laid out as GitHub's release download URLs are. With none, it
	// fetches from defaultUpdateURLs.
	UpdateURLs []string `json:"update_urls,omitempty"`
	// UpdateCA, in PEM, is a private CA the node trusts for its update URLs
	// as well as the public ones. It is for the checks' local feed, which
	// can have no public certificate, and is empty on a real node, which
	// fetches from servers with public ones. A release is trusted by its
	// signature, not by where it came from, so a wrong CA can only hold
	// updates back.
	UpdateCA string `json:"update_ca,omitempty"`
}

// The channels a node can follow, and the one that turns automatic
// upgrades off.
const (
	channelStable  = "stable"
	channelTesting = "testing"
	ChannelNone    = "none"
)

// defaultUpdateURLs are where a node with no update URLs of its own fetches
// releases: the project's update feed, which serves only releases it has
// checked against the project's keys, and GitHub, where the project
// publishes them, for when the feed cannot be reached.
var defaultUpdateURLs = []string{
	"https://updates.ghostlinux.dev",
	"https://github.com/GhostLinuxDev/ghostlinux/releases/download",
}

// maxUpdateURLs bounds the update URLs a node tries.
const maxUpdateURLs = 4

// windowLength is how long a node's update window lasts.
const windowLength = 2 * time.Hour

// daily is how settings name a window that opens every day.
const daily = "daily"

// Window is an update window, in UTC, that opens each week on Day, or each
// day when Daily is set.
type Window struct {
	Day   time.Weekday
	Daily bool
	// Start is the time of day the window opens.
	Start time.Duration
}

// String gives the window as settings hold it, such as "tue 03:00" or
// "daily 03:00".
func (w Window) String() string {
	day := daily
	if !w.Daily {
		day = strings.ToLower(w.Day.String()[:3])
	}
	return fmt.Sprintf("%s %02d:%02d", day, int(w.Start.Hours()), int(w.Start.Minutes())%60)
}

// period is how often the window opens.
func (w Window) period() int {
	if w.Daily {
		return 1
	}
	return 7
}

// Contains reports whether t falls in the window.
func (w Window) Contains(t time.Time) bool {
	return t.UTC().Before(w.openingBefore(t).Add(windowLength))
}

// openingBefore returns the most recent opening of the window at or before t.
func (w Window) openingBefore(t time.Time) time.Time {
	t = t.UTC()
	midnight := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	back := 0
	if !w.Daily {
		back = (int(t.Weekday()) - int(w.Day) + 7) % 7
	}
	start := midnight.AddDate(0, 0, -back).Add(w.Start)
	if start.After(t) {
		start = start.AddDate(0, 0, -w.period())
	}
	return start
}

// Next returns the next time the window opens after t, or the time the
// window opened if t is inside it.
func (w Window) Next(t time.Time) time.Time {
	start := w.openingBefore(t)
	if t.UTC().Before(start.Add(windowLength)) {
		return start
	}
	return start.AddDate(0, 0, w.period())
}

// ParseWindow reads a window as settings hold it: a day's first three
// letters, or daily, and a time in UTC on the hour or half hour, such as
// "tue 03:00" or "daily 03:00".
func ParseWindow(value string) (Window, error) {
	bad := fmt.Errorf("the update window %q must look like tue 03:00 or daily 03:00: a day or daily, and a time in UTC on the hour or half hour", value)
	day, clock, ok := strings.Cut(strings.ToLower(strings.TrimSpace(value)), " ")
	if !ok {
		return Window{}, bad
	}
	var window Window
	found := day == daily
	window.Daily = found
	for d := time.Sunday; d <= time.Saturday; d++ {
		if strings.ToLower(d.String()[:3]) == day {
			window.Day, found = d, true
		}
	}
	at, err := time.Parse("15:04", strings.TrimSpace(clock))
	if !found || err != nil || at.Minute()%30 != 0 {
		return Window{}, bad
	}
	window.Start = time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute
	return window, nil
}

// Channel returns the channel the node follows, ChannelNone for none.
func (n Node) Channel() string {
	if n.UpdateChannel == "" {
		return channelStable
	}
	return n.UpdateChannel
}

// Window returns the node's weekly update window: the one its settings give,
// or else a slot between 01:00 and 05:00 UTC picked from a hash of its name,
// so that nodes left to the default do not all restart at once.
func (n Node) Window() Window {
	window, err := ParseWindow(n.UpdateWindow)
	if n.UpdateWindow != "" && err == nil {
		return window
	}
	name := n.Name
	if name == "" {
		name = n.App
	}
	sum := sha256.Sum256([]byte("gohost update window\n" + name))
	slot := binary.BigEndian.Uint32(sum[:4]) % (7 * 5)
	// Five half-hour starts a night, from 01:00 to 03:00, so the window
	// ends by 05:00.
	return Window{Day: time.Weekday(slot / 5), Start: time.Hour + time.Duration(slot%5)*30*time.Minute}
}

// URLs returns where the node fetches releases from, in order.
func (n Node) URLs() []string {
	if len(n.UpdateURLs) == 0 {
		return slices.Clone(defaultUpdateURLs)
	}
	return n.UpdateURLs
}

// maxDeployFrom is how many addresses and networks DeployFrom may list.
const maxDeployFrom = 32

// parseDeployFrom reads an entry of DeployFrom: an IPv4 address, or a network
// such as 198.51.100.0/24.
func parseDeployFrom(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		addr, addrErr := netip.ParseAddr(value)
		if addrErr == nil {
			prefix, err = addr.Prefix(addr.BitLen())
		}
	}
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("the deploy_from entry %q must be an IPv4 address or network, such as 203.0.113.7 or 198.51.100.0/24", value)
	}
	return prefix.Masked(), nil
}

// DeployAllows reports whether address may connect to the deploy API: if
// DeployFrom is empty, or lists it.
func (n Node) DeployAllows(address netip.Addr) bool {
	if len(n.DeployFrom) == 0 {
		return true
	}
	address = address.Unmap()
	for _, entry := range n.DeployFrom {
		prefix, err := parseDeployFrom(entry)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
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
	err = n.checkUpdates()
	if err != nil {
		return err
	}
	if len(n.DeployFrom) > maxDeployFrom {
		return fmt.Errorf("deploy_from lists at most %d addresses and networks", maxDeployFrom)
	}
	for _, entry := range n.DeployFrom {
		_, err := parseDeployFrom(entry)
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

// updateURL is a base URL releases are fetched from, over HTTPS only.
var updateURL = regexp.MustCompile(`^https://[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?(:[0-9]{1,5})?(/[a-zA-Z0-9._~%-]+)*$`)

func (n Node) checkUpdates() error {
	switch n.UpdateChannel {
	case "", channelStable, channelTesting, ChannelNone:
	default:
		return fmt.Errorf("the update channel %q is not %s, %s or %s", n.UpdateChannel, channelStable, channelTesting, ChannelNone)
	}
	if n.UpdateWindow != "" {
		_, err := ParseWindow(n.UpdateWindow)
		if err != nil {
			return err
		}
	}
	if n.UpdateCA != "" && !validCA(n.UpdateCA) {
		return errors.New("the update CA is not a PEM certificate")
	}
	if len(n.UpdateURLs) > maxUpdateURLs {
		return fmt.Errorf("a node tries at most %d update URLs", maxUpdateURLs)
	}
	for _, u := range n.UpdateURLs {
		if !updateURL.MatchString(u) {
			return fmt.Errorf("the update URL %q must look like https://example.com/releases, with no query or ending slash", u)
		}
	}
	return nil
}

// maxRedirects is how many hostnames a node redirects to its own.
const maxRedirects = 8

func (n Node) checkRedirects() error {
	if len(n.RedirectFrom) == 0 {
		return nil
	}
	if net.ParseIP(n.HTTPS) != nil {
		return errors.New("only a node whose public address is a hostname redirects other hostnames to it")
	}
	if len(n.RedirectFrom) > maxRedirects {
		return fmt.Errorf("a node redirects at most %d hostnames", maxRedirects)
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
