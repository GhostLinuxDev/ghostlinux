package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

// reply is a node's answer to a request for the app's /info.
type reply struct {
	status int
	// Hostname is the name of the app node that answered.
	Hostname   string `json:"hostname"`
	AppVersion string `json:"app_version"`
}

// Treat any HTTP status as a reply. Only transport errors fail.
func (c *checker) get(n *node) (reply, error) {
	status, body, err := c.request(n, http.MethodGet, "/info")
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

func (c *checker) request(n *node, method, path string) (int, []byte, error) {
	client, err := qemu.Client(n.httpsPort, 5*time.Second)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(c.ctx, method, "https://"+qemu.Host+path, nil)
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
