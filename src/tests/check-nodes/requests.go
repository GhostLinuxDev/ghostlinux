package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// reply is a node's answer to a request for the app's home page.
type reply struct {
	status int
	// Hostname is the name of the app node that answered.
	Hostname   string `json:"hostname"`
	AppVersion string `json:"app_version"`
}

// get asks a node for the app over HTTPS. asIngress presents the client
// certificate app nodes accept. Any HTTP status is a reply. Only a failed
// request is an error.
func (c *checker) get(n *node, asIngress bool) (reply, error) {
	status, body, err := c.request(n, http.MethodGet, "/", asIngress)
	if err != nil {
		return reply{}, err
	}
	answer := reply{status: status}
	if status != http.StatusOK {
		return answer, nil
	}
	err = json.Unmarshal(body, &answer)
	if err != nil {
		return answer, fmt.Errorf("decode the reply from %s: %w", n.name, err)
	}
	return answer, nil
}

// request sends one HTTPS request to a node and returns the status and the
// start of the body. The node's certificate must be signed by the check's
// host CA.
func (c *checker) request(n *node, method, path string, asIngress bool) (int, []byte, error) {
	ca, err := os.ReadFile(filepath.Join(c.secrets, "host-ca", "ca-cert.pem"))
	if err != nil {
		return 0, nil, fmt.Errorf("read the host CA's certificate: %w", err)
	}
	config := &tls.Config{RootCAs: x509.NewCertPool()}
	if !config.RootCAs.AppendCertsFromPEM(ca) {
		return 0, nil, errors.New("the host CA's certificate is not valid")
	}
	if asIngress {
		certificate, err := tls.LoadX509KeyPair(filepath.Join(c.secrets, "ingress", "client-cert.pem"), filepath.Join(c.secrets, "ingress", "client-key.pem"))
		if err != nil {
			return 0, nil, fmt.Errorf("read the ingress client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	// A new connection each time, so every request meets the node as it is now.
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	request, err := http.NewRequestWithContext(c.ctx, method, fmt.Sprintf("https://127.0.0.1:%d%s", n.httpsPort, path), nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("request %s: %w", n.name, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return 0, nil, fmt.Errorf("read the reply from %s: %w", n.name, err)
	}
	return response.StatusCode, data, nil
}
