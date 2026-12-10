package server

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"
)

// Every server on port 443 bounds how long a client can hold a connection.
func TestFrontendTimeouts(t *testing.T) {
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
	public, err := Setup("192.0.2.1", nil, certificate, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	named, err := Setup("app.test", []string{"www.app.test"}, certificate, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	appNode, err := SetupMutual(certificate, newAuthority(t, "ingress").pem, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for name, server := range map[string]*http.Server{"an IP address": public, "a hostname": named, "an app node": appNode} {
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
