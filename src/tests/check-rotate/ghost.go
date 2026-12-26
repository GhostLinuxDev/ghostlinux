package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// passphrase seals the check's roots. They are thrown away with the check.
const passphrase = "check-rotate roots are thrown away"

// deployKey is one of the check's own deploy keys, kept outside the
// secrets folder ghost reads.
type deployKey struct {
	label  string
	dir    string
	public ed25519.PublicKey
	seed   []byte
}

func (k *deployKey) fingerprint() string {
	return keys.Ed25519Key(k.public).Fingerprint()
}

func (k *deployKey) encoded() string {
	return keys.Ed25519Key(k.public).String()
}

// newDeployKey makes a deploy key with no passphrase, in the files ghost
// writes: the seed, and the public key beside it.
func newDeployKey(dir, label string) (*deployKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key := &deployKey{label: label, dir: filepath.Join(dir, label), public: public, seed: private.Seed()}
	err = os.MkdirAll(key.dir, 0700)
	if err != nil {
		return nil, err
	}
	err = os.WriteFile(filepath.Join(key.dir, "key"), key.seed, 0600)
	if err != nil {
		return nil, err
	}
	err = os.WriteFile(filepath.Join(key.dir, "key.pub"), []byte(key.encoded()+"\n"), 0644)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// useDeployKey makes key the one ghost signs and connects with, as an
// operator does by putting it in the secrets folder.
func (c *checker) useDeployKey(key *deployKey) error {
	dir := filepath.Join(c.secrets, "deploy")
	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return err
	}
	for _, file := range []string{"key", "key.pub"} {
		err = os.Remove(filepath.Join(dir, file))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		err = copyFile(filepath.Join(dir, file), filepath.Join(key.dir, file))
		if err != nil {
			return err
		}
	}
	c.using = key
	return nil
}

// prepare copies the image twice, builds ghost, and makes the app's folder
// with a secrets folder of the check's own.
func (c *checker) prepare(temp, image string) error {
	build := exec.CommandContext(c.ctx, "go", "build", "-o", c.ghost, "./ghost")
	build.Stdout, build.Stderr = c.log, c.log
	err := build.Run()
	if err != nil {
		return fmt.Errorf("build ghost: %w", err)
	}
	err = copySource(c.app, "apps/canary")
	if err != nil {
		return err
	}
	err = os.MkdirAll(c.secrets, 0700)
	if err != nil {
		return err
	}
	ports, err := freePorts(2)
	if err != nil {
		return err
	}
	c.nodeA = &node{name: "node-a", deployPort: ports[0]}
	c.nodeB = &node{name: "node-b", deployPort: ports[1]}
	for _, n := range c.nodes() {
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
	return c.configure(c.app, c.secrets)
}

// configure writes an app folder's ghost.json, naming secrets, and its
// Makefile. Its only hosts are the check's own nodes, so the check can never
// deploy anywhere else.
func (c *checker) configure(dir, secrets string) error {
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
		"name":    "app",
		"hosts":   hosts,
		"secrets": secrets,
		"health":  map[string]string{"path": "/health", "timeout": healthTimeout},
	}, "", "  ")
	if err != nil {
		return err
	}
	err = os.MkdirAll(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(dir, "secrets", "ghost.json"), data, 0600)
	if err != nil {
		return err
	}
	// ghost builds the app with make ghost-build. The build number gives each
	// of its releases its own hash.
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -X main.build=%s-%d' -o bin/app .\n", c.nonce, c.build)
	return os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0644)
}

// run runs ghost in dir and returns its standard output.
func (c *checker) run(dir string, args ...string) ([]byte, error) {
	return c.runTo(c.log, dir, args...)
}

func (c *checker) runTo(log io.Writer, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(c.ctx, c.ghost, args...)
	cmd.Dir = dir
	// The roots' passphrase is the check's. The operator's deploy key
	// passphrase, which make may export, is no business of the check's.
	cmd.Env = append(withoutGhostVariables(os.Environ()),
		"GHOST_ROOT_PASSPHRASE="+passphrase, "GHOST_NEW_ROOT_PASSPHRASE="+passphrase)
	cmd.Stdout = io.MultiWriter(&stdout, log)
	cmd.Stderr = io.MultiWriter(&stderr, log)
	fmt.Fprintf(log, "$ cd %s && ghost %s\n", filepath.Base(dir), strings.Join(args, " "))
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s in %s: %w: %s", strings.Join(args, " "), filepath.Base(dir), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

func withoutGhostVariables(environment []string) []string {
	var kept []string
	for _, variable := range environment {
		if !strings.HasPrefix(variable, "GHOST_") {
			kept = append(kept, variable)
		}
	}
	return kept
}

// madeRoot matches the line on which ghost names a root it made.
var madeRoot = regexp.MustCompile(`Made root "([a-z0-9-]+)", (\S+)`)

// keys runs ghost root or ghost keys in dir and returns the fingerprint of
// the root it made, if it made one.
func (c *checker) keys(dir string, args ...string) (string, error) {
	output, err := c.run(dir, args...)
	if err != nil {
		return "", err
	}
	found := madeRoot.FindSubmatch(output)
	if found == nil {
		return "", nil
	}
	return string(found[2]), nil
}

// deploy builds a new release of the app and deploys it to each node in
// turn, which also gives each node the newest key list. It returns the
// release.
func (c *checker) deploy() (string, error) {
	c.build++
	err := c.configure(c.app, c.secrets)
	if err != nil {
		return "", err
	}
	// Build separately, to learn the release's hash.
	output, err := c.run(c.app, "build", "--json")
	if err != nil {
		return "", err
	}
	var manifest struct {
		// Release is the release's ID, which a node names it by.
		Release string `json:"release"`
	}
	err = json.Unmarshal(output, &manifest)
	if err != nil {
		return "", fmt.Errorf("read build output: %w", err)
	}
	for _, n := range c.nodes() {
		_, err = c.run(c.app, "deploy", n.name, "--no-build", "--allow-dirty")
		if err != nil {
			return "", err
		}
	}
	return manifest.Release, nil
}

// nodeStatus is the part of a node's status the check reads.
type nodeStatus struct {
	Current  string            `json:"current"`
	Previous string            `json:"previous"`
	KeyLists map[string]uint64 `json:"key_lists"`
	Trust    *struct {
		Lists []struct {
			List    string   `json:"list"`
			Version uint64   `json:"version"`
			Roots   []string `json:"roots"`
		} `json:"lists"`
		NodeKey           string `json:"node_key"`
		CertificateSigner string `json:"certificate_signer"`
	} `json:"trust"`
}

// status reads a node's status through ghost status.
func (c *checker) status(n *node) (nodeStatus, error) {
	var status nodeStatus
	output, err := c.run(c.app, "status", "--host", n.name, "--json")
	if err != nil {
		return status, err
	}
	err = json.Unmarshal(output, &status)
	if err != nil {
		return status, fmt.Errorf("decode the status of %s: %w", n.name, err)
	}
	if status.Trust == nil {
		return status, fmt.Errorf("the status of %s says nothing of what it trusts", n.name)
	}
	return status, nil
}

// expectTrust checks that a node holds version of the operator list, with
// exactly roots, and a certificate signed by signer.
func (c *checker) expectTrust(n *node, version uint64, roots []string, signer *deployKey) (nodeStatus, error) {
	status, err := c.status(n)
	if err != nil {
		return status, err
	}
	if status.KeyLists["operator"] != version {
		return status, fmt.Errorf("%s holds version %d of the key list, want %d", n.name, status.KeyLists["operator"], version)
	}
	var held []string
	for _, list := range status.Trust.Lists {
		if list.List == "operator" {
			held = list.Roots
		}
	}
	if !sameSet(held, roots) {
		return status, fmt.Errorf("%s trusts roots %v, want %v", n.name, held, roots)
	}
	if status.Trust.CertificateSigner != signer.fingerprint() {
		return status, fmt.Errorf("%s has a certificate signed by %s, want %s, deploy key %s", n.name, status.Trust.CertificateSigner, signer.fingerprint(), signer.label)
	}
	return status, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, item := range a {
		seen[item] = true
	}
	for _, item := range b {
		if !seen[item] {
			return false
		}
	}
	return true
}

// copySource copies a service's Go files into a new folder.
func copySource(to, from string) error {
	err := os.MkdirAll(to, 0755)
	if err != nil {
		return err
	}
	sources, err := filepath.Glob(filepath.Join(from, "*.go"))
	if err != nil {
		return err
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		err = copyFile(filepath.Join(to, filepath.Base(source)), source)
		if err != nil {
			return err
		}
	}
	return nil
}

// copyDir copies a folder of regular files, keeping their modes.
func copyDir(to, from string) error {
	return filepath.WalkDir(from, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, relative)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		err = copyFile(target, path)
		if err != nil {
			return err
		}
		return os.Chmod(target, info.Mode().Perm())
	})
}

// nodeDiskSize is the size of each test node's disk, with room for the
// releases the check deploys.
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
