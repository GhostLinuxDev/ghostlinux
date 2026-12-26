// Package settings defines signed node settings sent at enrolment and stored on
// the boot disk outside the image.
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
	// Changing App after enrolment requires wiping the node.
	App string `json:"app"`
	// HTTPS is the public hostname for which the proxy obtains a certificate.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom hosts get their own certificates and redirect to the HTTPS
	// hostname.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// RedirectPort80 supports legacy HTTP links. ACME uses port 443.
	RedirectPort80 bool `json:"redirect_port_80,omitempty"`
	// Name is the Linux hostname, and the node's name on its events.
	Name string `json:"name,omitempty"`
	// LogURL enables optional event delivery alongside console output. LogKey
	// authenticates LogSource and LogCA supplies a private PEM CA.
	LogURL string `json:"log_url,omitempty"`
	LogKey string `json:"log_key,omitempty"`
	LogCA  string `json:"log_ca,omitempty"`
	// Private optionally sets the second interface's address and prefix, e.g.
	// 10.131.0.7/16.
	Private string `json:"private,omitempty"`
	// Debug logs every request and lists the node's volumes at boot.
	Debug bool `json:"debug,omitempty"`
	// RelaxLimits disables per-address and per-key limits and handshake bans
	// for checks only. Leave unset on production nodes.
	RelaxLimits bool `json:"relax_limits,omitempty"`
	// DeployFrom filters IPv4 addresses and networks before TLS. Empty allows
	// all addresses through to authentication.
	DeployFrom []string `json:"deploy_from,omitempty"`
	// UpdateChannel selects stable (default), testing or none.
	UpdateChannel string `json:"update_channel,omitempty"`
	// UpdateWindow starts a UTC restart window of windowLength, e.g. "tue
	// 03:00" or "daily 03:00". Empty uses a weekly slot based on node name.
	UpdateWindow string `json:"update_window,omitempty"`
	// UpdateURLs overrides the default sources with ordered GitHub-style
	// download bases.
	UpdateURLs []string `json:"update_urls,omitempty"`
	// UpdateCA adds a private PEM CA for test feeds. Releases still require
	// valid signatures.
	UpdateCA string `json:"update_ca,omitempty"`
}

const (
	channelStable  = "stable"
	channelTesting = "testing"
	ChannelNone    = "none"
)

// Try the verified project feed first, then GitHub Releases.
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

// Window opens weekly on Day or daily when Daily is set, always in UTC.
type Window struct {
	Day   time.Weekday
	Daily bool
	// Start is the time of day the window opens.
	Start time.Duration
}

// String formats the schedule as "tue 03:00" or "daily 03:00".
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

// Next returns the current window's start or the next opening after t.
func (w Window) Next(t time.Time) time.Time {
	start := w.openingBefore(t)
	if t.UTC().Before(start.Add(windowLength)) {
		return start
	}
	return start.AddDate(0, 0, w.period())
}

// ParseWindow accepts a three-letter weekday or daily and a UTC time on the hour
// or half hour.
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

// Window defaults to a weekly 01:00–05:00 UTC slot staggered by node name.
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
	// Five half-hour start times allow the window to end by 05:00.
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

// DeployAllows permits all addresses when DeployFrom is empty.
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

// ParsePrivate requires a host address in a private IPv4 network.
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

// Load returns ErrNone for missing settings.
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

// Reserve this suffix to keep app and GoHost event sources distinct.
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
	if !hostname.MatchString(n.HTTPS) || net.ParseIP(n.HTTPS) != nil {
		return fmt.Errorf("https %q is not a hostname; set https to the public DNS name", n.HTTPS)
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
