package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

// Each canary copy targets only test nodes.
type service struct {
	name, dir string
	build     int
}

func (c *checker) prepare(temp, image string) error {
	err := fixture.CopyCredentials(c.secrets, c.keyList)
	if err != nil {
		return err
	}
	err = fixture.CopySource(c.app.dir, "apps/canary")
	if err != nil {
		return err
	}
	if err := c.ghost.Build(c.ctx, c.log); err != nil {
		return err
	}
	ports, err := qemu.FreePorts(4)
	if err != nil {
		return err
	}
	c.appA = &node{name: "app-a", service: &c.app}
	c.appB = &node{name: "app-b", service: &c.app}
	for i, n := range c.nodes() {
		n.httpsPort, n.deployPort = ports[2*i], ports[2*i+1]
		n.image = filepath.Join(temp, n.name+".img")
		err = fixture.CopyDisk(n.image, image)
		if err != nil {
			return err
		}
	}
	// ghost enrol needs the config before the first deploy.
	return c.configure(&c.app)
}

func (c *checker) hostEntries(s *service) map[string]any {
	hosts := map[string]any{}
	for _, n := range c.nodes() {
		if n.service != s {
			continue
		}
		hosts[n.name] = map[string]any{
			"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(n.deployPort)),
			"https":   qemu.Host,
			"name":    n.name,
			// The check reaches each node from one address many times a minute.
			"relax_limits": true,
		}
	}
	return hosts
}

func (c *checker) configure(s *service) error {
	data, err := json.MarshalIndent(map[string]any{
		"schema":  1,
		"name":    s.name,
		"hosts":   c.hostEntries(s),
		"secrets": c.secrets,
		"health":  map[string]string{"path": "/health", "timeout": healthTimeout},
	}, "", "  ")
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(s.dir, "secrets", "ghost.json"), data, 0600)
	if err != nil {
		return err
	}
	// Vary the build number to give each release a unique hash.
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -X main.build=%s-%d' -o bin/app .\n", c.nonce, s.build)
	return os.WriteFile(filepath.Join(s.dir, "Makefile"), []byte(makefile), 0644)
}

// run runs ghost in a service's folder and returns its standard output.
func (c *checker) run(dir string, args ...string) ([]byte, error) {
	return c.ghost.Run(c.ctx, c.log, dir, args...)
}

func (c *checker) deploy(s *service) (string, error) {
	s.build++
	err := c.configure(s)
	if err != nil {
		return "", err
	}
	// Build separately to record the executable hash the app reports.
	output, err := c.run(s.dir, "build", "--json")
	if err != nil {
		return "", err
	}
	var manifest struct {
		SHA256 string `json:"sha256"`
	}
	err = json.Unmarshal(output, &manifest)
	if err != nil {
		return "", fmt.Errorf("read build output: %w", err)
	}
	err = c.deployBuilt(s)
	return manifest.SHA256, err
}

// Deploy by name so failures identify the node.
func (c *checker) deployBuilt(s *service) error {
	for _, n := range c.nodes() {
		if n.service != s {
			continue
		}
		_, err := c.run(s.dir, "deploy", n.name, "--no-build", "--allow-dirty")
		if err != nil {
			return err
		}
	}
	return nil
}
