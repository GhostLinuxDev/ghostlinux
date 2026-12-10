package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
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
	err := c.prepareSecrets()
	if err != nil {
		return err
	}
	err = copySource(c.app.dir, "apps/canary")
	if err != nil {
		return err
	}
	build := exec.CommandContext(c.ctx, "go", "build", "-o", c.ghost, "./ghost")
	build.Stdout, build.Stderr = c.log, c.log
	err = build.Run()
	if err != nil {
		return fmt.Errorf("build ghost: %w", err)
	}
	ports, err := freePorts(4)
	if err != nil {
		return err
	}
	c.appA = &node{name: "app-a", service: &c.app, names: appAAddress}
	c.appB = &node{name: "app-b", service: &c.app, names: appBAddress}
	for i, n := range c.nodes() {
		n.httpsPort, n.deployPort = ports[2*i], ports[2*i+1]
		n.image = filepath.Join(temp, n.name+".img")
		err = copyFile(n.image, image)
		if err != nil {
			return err
		}
		// A node grows its boot disk into a larger disk, as on a droplet.
		err = os.Truncate(n.image, nodeDiskSize)
		if err != nil {
			return err
		}
	}
	// ghost enrol needs the config before the first deploy.
	return c.configure(&c.app)
}

// prepareSecrets gives ghost a secrets folder of its own for the check. It
// holds copies of the operator's deploy key, of the key list the image was
// built with, which must name that key, and of the ingress set, which the app
// nodes are to accept. The operator's roots are never read.
func (c *checker) prepareSecrets() error {
	for _, dir := range []string{"", "deploy", "keys", "host", "ingress"} {
		err := os.MkdirAll(filepath.Join(c.secrets, dir), 0700)
		if err != nil {
			return err
		}
	}
	credentials, err := operator.Dir()
	if err != nil {
		return err
	}
	files := []string{
		"deploy/key",
		"host/ingress-ca.pem", "ingress/client-cert.pem", "ingress/client-key.pem",
	}
	for _, file := range files {
		from := filepath.Join(credentials, file)
		err := copyFile(filepath.Join(c.secrets, file), from)
		if err != nil {
			return fmt.Errorf("copy %s (run ghost credentials first): %w", from, err)
		}
	}
	err = copyFile(filepath.Join(c.secrets, "keys", "operator.json"), c.keyList)
	if err != nil {
		return fmt.Errorf("copy the key list %s: %w", c.keyList, err)
	}
	return nil
}

// copySource copies a service's Go files, and the named others inside it,
// into a new folder with a secrets folder for ghost.
func copySource(to, from string, others ...string) error {
	err := os.MkdirAll(filepath.Join(to, "secrets"), 0700)
	if err != nil {
		return err
	}
	sources, err := filepath.Glob(filepath.Join(from, "*.go"))
	if err != nil {
		return err
	}
	for _, other := range others {
		sources = append(sources, filepath.Join(from, other))
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		target := filepath.Join(to, strings.TrimPrefix(source, from+string(filepath.Separator)))
		err = os.MkdirAll(filepath.Dir(target), 0755)
		if err != nil {
			return err
		}
		err = copyFile(target, source)
		if err != nil {
			return err
		}
	}
	return nil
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
			"name":    n.name,
			// An app node accepts requests from ingress only.
			"ingress": true,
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
	return c.runTo(c.log, dir, args...)
}

func (c *checker) runTo(log io.Writer, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(c.ctx, c.ghost, args...)
	cmd.Dir = dir
	cmd.Stdout = io.MultiWriter(&stdout, log)
	cmd.Stderr = io.MultiWriter(&stderr, log)
	fmt.Fprintf(log, "$ cd %s && ghost %s\n", filepath.Base(dir), strings.Join(args, " "))
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s in %s: %w: %s", args[0], filepath.Base(dir), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// deploy builds a new release of a service and deploys it to both of its
// nodes in turn. It returns the release.
func (c *checker) deploy(s *service) (string, error) {
	s.build++
	err := c.configure(s)
	if err != nil {
		return "", err
	}
	// Build separately, to learn the release's hash.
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

// nodeDiskSize is the size of each test node's disk, with room for the
// releases the checks deploy.
const nodeDiskSize = 128 << 20

func copyFile(to, from string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close())
}

// freePorts finds unused loopback ports, so the check can run beside images
// started with make start-image.
func freePorts(count int) ([]int, error) {
	var ports []int
	for range count {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("find a free port: %w", err)
		}
		defer listener.Close()
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}
