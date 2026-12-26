package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// service is a temporary copy of the canary app, with a ghost.json of its own
// that names only the check's nodes.
type service struct {
	name, dir string
	build     int
}

// prepare copies the image twice, the credentials and the app's source, and
// builds ghost.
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

// hostEntries returns the host entries for a service's nodes. They are all
// that tells a node what it is.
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

// configure writes a service's ghost.json and its Makefile. Its only hosts
// are the check's own nodes, so the check can never deploy anywhere else.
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
	// ghost builds the app with make ghost-build. The build number gives each
	// of its releases its own hash.
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -X main.build=%s-%d' -o bin/app .\n", c.nonce, s.build)
	return os.WriteFile(filepath.Join(s.dir, "Makefile"), []byte(makefile), 0644)
}

// run runs ghost in a service's folder and returns its standard output.
func (c *checker) run(dir string, args ...string) ([]byte, error) {
	return c.ghost.Run(c.ctx, c.log, dir, args...)
}

// deploy builds a new release of a service and deploys it to both of its
// nodes in turn. It returns the release.
func (c *checker) deploy(s *service) (string, error) {
	s.build++
	err := c.configure(s)
	if err != nil {
		return "", err
	}
	// Build separately, to learn the SHA-256 of the executable, which the
	// app reports as its version.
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

// deployBuilt deploys a service's built release to each of its nodes in
// turn, naming each, so that a failure says which node it was on.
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
