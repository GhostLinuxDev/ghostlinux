package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// A failure is reported for the node's own names, at most once an hour for
// each, and never for a name a scanner made up or for none.
func TestReportFailure(t *testing.T) {
	failures := ratelimit.New(1, failureEvery)
	allowed := []string{"example.com", "www.example.com"}
	now := time.Now()
	failed := errors.New("acme: rate limited")

	if !reportFailure(failures, allowed, "Example.com.", failed, now) {
		t.Error("a failure for the node's own name was not reported")
	}
	if reportFailure(failures, allowed, "example.com", failed, now.Add(time.Minute)) {
		t.Error("a second failure within the hour was reported")
	}
	if !reportFailure(failures, allowed, "www.example.com", failed, now.Add(time.Minute)) {
		t.Error("a failure for another of the node's names was held back")
	}
	if reportFailure(failures, allowed, "scanner.test", failed, now) || reportFailure(failures, allowed, "", failed, now) {
		t.Error("a failure for a name the node does not have was reported")
	}
	if !reportFailure(failures, allowed, "example.com", failed, now.Add(failureEvery+time.Minute)) {
		t.Error("a failure an hour later was not reported")
	}
}

// A certificate is reported once it is within ExpiryWarning of expiry, as an
// error once it has expired.
func TestExpiring(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		left  time.Duration
		level events.Level
	}{
		{60 * 24 * time.Hour, 0},
		{ExpiryWarning + time.Hour, 0},
		{10 * 24 * time.Hour, events.LevelWarn},
		{-time.Hour, events.LevelError},
	}
	for _, c := range cases {
		cert := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: now.Add(c.left)}}
		event, err := expiring("example.com", cert, now)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.level == 0 && event != nil:
			t.Errorf("a certificate with %s left was reported: %s", c.left, event.Message)
		case c.level != 0 && event == nil:
			t.Errorf("a certificate with %s left was not reported", c.left)
		case c.level != 0 && (event.Level != c.level || event.Event != "gohost.certificate_expiring"):
			t.Errorf("a certificate with %s left was reported as %v %s", c.left, event.Level, event.Event)
		}
	}
	_, err := expiring("example.com", &tls.Certificate{}, now)
	if err == nil {
		t.Error("an empty certificate was not refused")
	}
}
