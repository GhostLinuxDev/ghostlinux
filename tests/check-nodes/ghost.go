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

func (c *checker) prepare(temp, image string) error {
	err := fixture.CopyCredentials(c.secrets, c.keyList)
	if err != nil {
		return err
	}
	err = fixture.CopySource(c.appDir, "apps/canary")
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
	c.appA = &node{name: "app-a"}
	c.appB = &node{name: "app-b"}
	for i, n := range c.nodes() {
		n.httpsPort, n.deployPort = ports[2*i], ports[2*i+1]
		n.image = filepath.Join(temp, n.name+".img")
		err = fixture.CopyDisk(n.image, image)
		if err != nil {
			return err
		}
	}
	// ghost enrol needs the config before the first deploy.
	return c.configure()
}

func (c *checker) configure() error {
	hosts := map[string]any{}
	for _, n := range c.nodes() {
		hosts[n.name] = map[string]any{
			"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(n.deployPort)),
			"https":   qemu.Host,
			"name":    n.name,
			// The check reaches each node from one address many times a minute.
			"relax_limits": true,
		}
	}
	data, err := json.MarshalIndent(map[string]any{
		"schema":  1,
		"name":    appName,
		"hosts":   hosts,
		"secrets": c.secrets,
		"health":  map[string]string{"path": "/health", "timeout": healthTimeout},
	}, "", "  ")
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(c.appDir, "secrets", "ghost.json"), data, 0600)
	if err != nil {
		return err
	}
	// Vary the build number to give each release a unique hash.
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -X main.build=%s-%d' -o bin/app .\n", c.nonce, c.build)
	return os.WriteFile(filepath.Join(c.appDir, "Makefile"), []byte(makefile), 0644)
}

func (c *checker) run(args ...string) ([]byte, error) {
	return c.ghost.Run(c.ctx, c.log, c.appDir, args...)
}

func (c *checker) deploy() (string, error) {
	c.build++
	err := c.configure()
	if err != nil {
		return "", err
	}
	// Build separately to record the executable hash the app reports.
	output, err := c.run("build", "--json")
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
	// Deploy by name so failures identify the node.
	for _, n := range c.nodes() {
		_, err = c.run("deploy", n.name, "--no-build", "--allow-dirty")
		if err != nil {
			return manifest.SHA256, err
		}
	}
	return manifest.SHA256, nil
}
