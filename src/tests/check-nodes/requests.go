package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// reply is a node's answer to a request for the app's /info.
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
	status, body, err := c.request(n, http.MethodGet, "/info", asIngress)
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
// start of the body. The node's certificate must be signed by the deploy
// key.
func (c *checker) request(n *node, method, path string, asIngress bool) (int, []byte, error) {
	seed, err := os.ReadFile(filepath.Join(c.secrets, "deploy", "key"))
	if err != nil {
		return 0, nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return 0, nil, errors.New("the check needs a deploy key with no passphrase")
	}
	config := deploykey.NodeClient([]ed25519.PublicKey{ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)}, "127.0.0.1")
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
