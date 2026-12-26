// Package qemu connects to the test disks prepared by make qemu-images.
package qemu

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

const Host = "app.localhost"
const Certificate = "output/qemu/web.crt"

// Client verifies the test hostname and certificate while dialing QEMU's loopback
// port directly.
func Client(port int, timeout time.Duration) (*http.Client, error) {
	data, err := os.ReadFile(Certificate)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid QEMU web certificate")
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: Host},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		},
	}}, nil
}
