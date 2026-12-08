// Package events prints GoHost's own events on the console and, when the
// node's settings name a log URL, also posts them there in the background, as
// a JSON array to <url>/events.
package events

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Level is how severe an event is, lower numbers being more severe.
type Level int

const (
	LevelError Level = 1
	LevelWarn  Level = 10
	LevelInfo  Level = 20
)

// Status codes for outcomes that are not HTTP statuses.
const (
	StatusDeploymentActivated   = 1101
	StatusCandidateHealthFailed = 1102
)

// Event is one of GoHost's events, as it is sent to the log URL.
type Event struct {
	Level      Level                      `json:"level"`
	Event      string                     `json:"event"`
	Message    string                     `json:"message"`
	Time       time.Time                  `json:"time"`
	Version    int                        `json:"version"`
	Status     int                        `json:"status"`
	Source     string                     `json:"source,omitempty"`
	Node       string                     `json:"node,omitempty"`
	Release    string                     `json:"release,omitempty"`
	URL        string                     `json:"url,omitempty"`
	Attributes map[string]json.RawMessage `json:"attributes"`
	// EventID lets the receiver tell a batch sent again from new events.
	EventID string `json:"event_id,omitempty"`
}

// Options are the settings for Setup.
type Options struct {
	// URL is where events are posted. Without one they are only printed.
	URL string
	// Key is sent as a bearer token, if set.
	Key string
	// CA is the PEM certificate of a private CA that signs the URL's
	// certificate, if it has one.
	CA []byte
	// Source and Node are added to each event.
	Source, Node string
}

const (
	// queueSize is how many events may wait to be sent.
	queueSize = 1000
	// batchSize is the most events sent at once.
	batchSize = 100
	// maxError keeps an event within a receiver's size limit.
	maxError = 500
	// A batch that fails as if the log app were restarting is sent once more,
	// after a random delay between these, so that a fleet does not retry at
	// once. The receiver drops events it already has by their EventID.
	retryMin = 2 * time.Second
	retryMax = 5 * time.Second
)

type sender struct {
	url, key, source, node string
	client                 *http.Client
}

var (
	current atomic.Pointer[sender]
	queue   = make(chan Event, queueSize)
	pending sync.WaitGroup
	start   sync.Once
	// sleep waits before a retry, and is replaced in tests.
	sleep = time.Sleep
)

// forwarding is set in a process that passes its events to GoHost.
var forwarding atomic.Pointer[func(Event)]

// Forward hands every event sent from now on to forward, in place of
// printing and posting it, for a process that GoHost runs, such as the
// frontend, which passes them to GoHost to send. A nil forward stops it.
func Forward(forward func(Event)) {
	if forward == nil {
		forwarding.Store(nil)
		return
	}
	forwarding.Store(&forward)
}

// Setup sets where events go. Call it again when the settings change.
func Setup(options Options) error {
	s := &sender{source: options.Source, node: options.Node}
	if options.URL != "" {
		err := checkURL(options.URL)
		if err != nil {
			return err
		}
		transport := &http.Transport{}
		if len(options.CA) > 0 {
			roots, err := x509.SystemCertPool()
			if err != nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM(options.CA) {
				return errors.New("the log CA holds no certificate")
			}
			transport.TLSClientConfig = &tls.Config{RootCAs: roots}
		}
		s.url, s.key = options.URL, options.Key
		s.client = &http.Client{
			Timeout:   5 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	current.Store(s)
	return nil
}

// Send prints an event on the console and, with a log URL set, queues it to
// be posted there. It never waits for the network.
func Send(event Event) {
	forward := forwarding.Load()
	if forward != nil {
		(*forward)(event)
		return
	}
	s := current.Load()
	if s == nil {
		s = &sender{}
	}
	if event.Level == 0 {
		event.Level = LevelInfo
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	if event.Source == "" {
		event.Source = s.source
	}
	if event.Node == "" {
		event.Node = s.node
	}
	event.Version = 1
	event.EventID = rand.Text()
	log.Print(Line(event))
	if s.url == "" {
		return
	}
	start.Do(func() { go send() })
	pending.Add(1)
	select {
	case queue <- event:
	default:
		pending.Done()
		log.Printf("GoHost events: %s not sent, as too many are waiting", event.Event)
	}
}

// Flush waits up to a limit for the queued events to be sent.
func Flush(limit time.Duration) {
	sent := make(chan struct{})
	go func() {
		pending.Wait()
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(limit):
	}
}

// Line is how an event is printed on the console.
func Line(event Event) string {
	var line strings.Builder
	fmt.Fprintf(&line, "GoHost event %s: %s", event.Event, event.Message)
	if event.Release != "" {
		fmt.Fprintf(&line, " release=%s", event.Release[:min(len(event.Release), 12)])
	}
	if event.Status != 0 {
		fmt.Fprintf(&line, " status=%d", event.Status)
	}
	if event.URL != "" {
		fmt.Fprintf(&line, " url=%s", event.URL)
	}
	names := make([]string, 0, len(event.Attributes))
	for name := range event.Attributes {
		// The app's output is printed line by line where it is gathered.
		if name != "output" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&line, " %s=%s", name, event.Attributes[name])
	}
	return line.String()
}

// Attributes encodes values as an event's attributes, leaving out any that
// cannot be encoded.
func Attributes(values map[string]any) map[string]json.RawMessage {
	encoded := map[string]json.RawMessage{}
	for name, value := range values {
		data, err := json.Marshal(value)
		if err == nil {
			encoded[name] = data
		}
	}
	return encoded
}

// ErrorAttributes returns the attributes for an event caused by err.
func ErrorAttributes(err error) map[string]json.RawMessage {
	message := err.Error()
	message = strings.ToValidUTF8(message[:min(len(message), maxError)], "")
	return Attributes(map[string]any{"error": message})
}

// send posts queued events in batches, one batch at a time.
func send() {
	for event := range queue {
		batch := []Event{event}
	more:
		for len(batch) < batchSize {
			select {
			case next := <-queue:
				batch = append(batch, next)
			default:
				break more
			}
		}
		err := post(current.Load(), batch)
		var retry retryError
		if errors.As(err, &retry) {
			sleep(retryMin + mathrand.N(retryMax-retryMin))
			err = post(current.Load(), batch)
		}
		if err != nil {
			log.Printf("GoHost events: %d not sent: %v", len(batch), err)
		}
		pending.Add(-len(batch))
	}
}

func post(s *sender, batch []Event) error {
	if s == nil || s.url == "" {
		return nil
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	endpoint, err := url.JoinPath(s.url, "events")
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.key != "" {
		req.Header.Set("Authorization", "Bearer "+s.key)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return retryError{err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("the log URL answered %s", res.Status)
		switch res.StatusCode {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return retryError{err}
		}
		return err
	}
	return nil
}

// retryError is a failure worth one more try: the log URL could not be
// reached, or answered as if its app were starting, restarting or busy.
type retryError struct{ err error }

func (e retryError) Error() string { return e.err.Error() }

func (e retryError) Unwrap() error { return e.err }

// Local reports whether a log URL is plain HTTP to this machine's loopback
// address, such as http://127.0.0.1 on the node that runs the log app.
func Local(raw string) bool {
	address, err := url.Parse(raw)
	if err != nil || address.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(address.Hostname())
	return ip != nil && ip.IsLoopback()
}

// checkURL refuses a log URL that would send the key unencrypted: plain HTTP
// is allowed only to this machine, and to names ending in .test.
func checkURL(raw string) error {
	address, err := url.Parse(raw)
	if err != nil || address.Host == "" {
		return errors.New("the log URL must start with https://")
	}
	host := strings.ToLower(address.Hostname())
	switch address.Scheme {
	case "https":
		return nil
	case "http":
		ip := net.ParseIP(host)
		if host == "localhost" || strings.HasSuffix(host, ".test") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("the log URL must start with https://, so that the key is not sent unencrypted to %s", host)
	}
	return fmt.Errorf("the log URL must start with https://, not %s://", address.Scheme)
}
