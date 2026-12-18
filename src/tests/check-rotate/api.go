package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// call sends one request to a node's deploy API as the holder of key, and
// returns the status and the start of the body. A node that refuses the key
// ends the TLS handshake, which is an error. The node's certificate may be
// signed by any of the check's deploy keys.
func (c *checker) call(n *node, key *deployKey, method, path string, body []byte) (int, []byte, error) {
	certificate, err := deploykey.ClientCertificate(ed25519.NewKeyFromSeed(key.seed))
	if err != nil {
		return 0, nil, err
	}
	config, err := deploykey.NodeClient([]ed25519.PublicKey{c.keyA.public, c.keyB.public}, "127.0.0.1")
	if err != nil {
		return 0, nil, err
	}
	config.Certificates = []tls.Certificate{certificate}
	// A new connection each time, so every request meets the node as it is now.
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	request, err := http.NewRequestWithContext(c.ctx, method, fmt.Sprintf("https://127.0.0.1:%d%s", n.deployPort, path), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s on %s: %w", method, path, n.name, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return 0, nil, fmt.Errorf("read the reply from %s: %w", n.name, err)
	}
	fmt.Fprintf(c.log, "%s %s on %s with deploy key %s: HTTP %d %s\n", method, path, n.name, key.label, response.StatusCode, bytes.TrimSpace(data))
	return response.StatusCode, data, nil
}

// expectRefused checks that a node will not talk to the holder of key at
// all, for any request: it ends the handshake, or at least answers 403.
func (c *checker) expectRefused(n *node, key *deployKey) error {
	requests := []struct{ method, path string }{
		{http.MethodGet, "/v1/status"},
		{http.MethodPost, "/v1/identity/rekey"},
		{http.MethodPost, "/v1/system/restart"},
		{http.MethodPut, "/v1/config"},
		{http.MethodPut, "/v1/keys"},
	}
	for _, r := range requests {
		status, _, err := c.call(n, key, r.method, r.path, []byte("{}"))
		if err == nil && status != http.StatusForbidden {
			return fmt.Errorf("%s answered %s %s from retired deploy key %s with HTTP %d", n.name, r.method, r.path, key.label, status)
		}
	}
	return nil
}

// putKeyList sends a node a signed key list read from file, as ghost does,
// with the current deploy key, and returns the node's answer.
func (c *checker) putKeyList(n *node, file string) (int, []byte, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return 0, nil, err
	}
	var envelope keys.Envelope
	err = json.Unmarshal(data, &envelope)
	if err != nil {
		return 0, nil, fmt.Errorf("%s: %w", file, err)
	}
	body, err := json.Marshal(map[string]any{"list": envelope})
	if err != nil {
		return 0, nil, err
	}
	return c.call(n, c.using, http.MethodPut, "/v1/keys", body)
}
