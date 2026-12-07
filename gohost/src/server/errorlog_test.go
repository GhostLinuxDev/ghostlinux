package server

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

func TestErrorLogCountsHandshakes(t *testing.T) {
	var printed bytes.Buffer
	flags := log.Flags()
	log.SetOutput(&printed)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
		handshakesMu.Lock()
		clear(handshakes)
		handshakesMu.Unlock()
	})

	public, deploy := ErrorLog("https"), ErrorLog("deploy")
	public.Print("http: TLS handshake error from 192.0.2.1:1000: EOF")
	public.Print("http: TLS handshake error from 192.0.2.2:1000: remote error: tls: bad certificate")
	deploy.Print("http: TLS handshake error from 192.0.2.3:1000: " + strings.Repeat("x", 300))
	public.Print("http: panic serving 192.0.2.4:1000: boom")

	if got := strings.TrimSpace(printed.String()); got != "http: panic serving 192.0.2.4:1000: boom" {
		t.Fatalf("logged %q, want only the line that is not about a handshake", got)
	}
	counts := FailedHandshakes()
	https := counts["https"]
	if https.Failed != 2 || https.Last != "192.0.2.2:1000: remote error: tls: bad certificate" || https.LastAt.IsZero() {
		t.Fatalf("https: %+v", https)
	}
	if counts["deploy"].Failed != 1 || len(counts["deploy"].Last) != maxHandshakeDetail {
		t.Fatalf("deploy: %+v", counts["deploy"])
	}
	// The status gets a copy.
	counts["https"] = Handshakes{}
	if FailedHandshakes()["https"].Failed != 2 {
		t.Fatal("changing the returned map changed the counts")
	}
}
