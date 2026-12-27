package server

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// Every server on port 443 bounds how long a client can hold a connection.
func TestFrontendTimeouts(t *testing.T) {
	lookup := fixedRoute(http.NotFoundHandler(), route.Limits{})
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
	if _, err := Setup("192.0.2.1", nil, certificate, lookup); err == nil {
		t.Fatal("accepted an IP address for public HTTPS")
	}
	public, err := Setup("app.test", nil, certificate, lookup)
	if err != nil {
		t.Fatal(err)
	}
	named, err := Setup("app.test", []string{"www.app.test"}, certificate, lookup)
	if err != nil {
		t.Fatal(err)
	}
	for name, server := range map[string]*http.Server{"a hostname": public, "redirects": named} {
		if server.ReadHeaderTimeout != 5*time.Second || server.ReadTimeout != ReadTimeout ||
			server.WriteTimeout != WriteTimeout || server.IdleTimeout != 90*time.Second || server.MaxHeaderBytes != 64<<10 {
			t.Errorf("the server for %s: headers %s, read %s, write %s, idle %s, header bytes %d", name,
				server.ReadHeaderTimeout, server.ReadTimeout, server.WriteTimeout, server.IdleTimeout, server.MaxHeaderBytes)
		}
		if server.TLSConfig == nil || server.TLSConfig.MinVersion != tls.VersionTLS13 {
			t.Errorf("the server for %s accepts versions older than TLS 1.3", name)
		}
	}
	// A slow upload must still leave time for the answer.
	if ReadTimeout <= 0 || WriteTimeout <= ReadTimeout {
		t.Fatalf("read %s, write %s", ReadTimeout, WriteTimeout)
	}
}
