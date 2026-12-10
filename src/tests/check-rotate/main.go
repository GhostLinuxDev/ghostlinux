// Command check-rotate boots two copies of the image with no key list in QEMU,
// claims them with a root and deploy key of its own, and rotates every key
// they trust through its phases: a second deploy key and root are added
// (Overlap), ghost signs with the new deploy key and each node makes a new key
// of its own (Switch), and the old deploy key and root are removed (Retire).
// It then checks that the nodes refuse the old deploy key, an older list, and
// a list signed by the old root, and that what they trust survives a
// rollback and a restart. It reads none of the operator's credentials. Run
// it from the repository root.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

const (
	logDir   = "output/log"
	ghostLog = logDir + "/check-rotate.log"
	// bootTimeout is how long a node has to boot under QEMU's emulated CPU.
	bootTimeout = 2 * time.Minute
	// healthTimeout is how long a release has to pass its health check.
	healthTimeout = "15s"
	stopTimeout   = 15 * time.Second
	// deployListening is what GoHost logs once the deploy API accepts
	// connections.
	deployListening = "GoHost deploy: serving mTLS"
)

func main() {
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "Usage: check-rotate IMAGE")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := run(ctx, flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-rotate failed: %v\nSee %s and %s/check-rotate-*.log\n", err, ghostLog, logDir)
		os.Exit(1)
	}
	fmt.Println("check-rotate passed.")
}

type checker struct {
	ctx context.Context
	log io.Writer
	// app is a copy of the canary app, which ghost builds and deploys.
	app string
	// secrets is the app's secrets folder: the check's roots, key list and
	// the deploy key ghost uses.
	secrets string
	ghost   string
	temp    string
	nonce   string
	build   int
	// The check's two deploy keys, A before the rotation and B after, and
	// the one in the secrets folder now.
	keyA, keyB, using *deployKey
	// The fingerprints of the check's roots, R1 before the rotation and R2
	// after.
	root1, root2 string
	nodeA, nodeB *node
}

func run(ctx context.Context, image string) error {
	info, err := os.Stat(image)
	if err != nil {
		return fmt.Errorf("open the image with no key list (run make image first): %w", err)
	}
	for _, dir := range []string{logDir, "output/tmp"} {
		err = os.MkdirAll(dir, 0755)
		if err != nil {
			return err
		}
	}
	log, err := os.Create(ghostLog)
	if err != nil {
		return err
	}
	defer log.Close()
	// The app must be inside the module to build.
	temp, err := os.MkdirTemp("output/tmp", "check-rotate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	temp, err = filepath.Abs(temp)
	if err != nil {
		return err
	}
	c := &checker{
		ctx: ctx, log: log, temp: temp,
		app:     filepath.Join(temp, "app"),
		secrets: filepath.Join(temp, "secrets"),
		ghost:   filepath.Join(temp, "ghost"),
		nonce:   strconv.FormatInt(time.Now().UnixNano(), 36),
	}
	c.step("Checking %s, built %s. The image itself is not changed.", image, info.ModTime().Format(time.DateTime))
	err = c.prepare(temp, image)
	if err != nil {
		return err
	}
	defer c.killAll()
	return c.scenario()
}

func (c *checker) nodes() []*node {
	return []*node{c.nodeA, c.nodeB}
}

func (c *checker) killAll() {
	for _, n := range c.nodes() {
		n.vm.kill()
	}
}

func (c *checker) scenario() error {
	phases := []struct {
		name string
		run  func() error
	}{
		{"claim", c.claim},
		{"overlap", c.overlap},
		{"switch", c.switchKeys},
		{"retire", c.retire},
		{"refusals", c.refusals},
		{"rollback and restart", c.rollbackAndRestart},
	}
	for _, phase := range phases {
		err := phase.run()
		if err != nil {
			return fmt.Errorf("%s: %w", phase.name, err)
		}
	}
	for _, n := range c.nodes() {
		err := n.vm.shutdown()
		if err != nil {
			return fmt.Errorf("%s: %w", n.name, err)
		}
	}
	c.step("ok  both nodes powered off cleanly")
	return nil
}

// claim makes deploy key A and root R1, boots both nodes, claims each with
// the code on its console, and deploys to them.
func (c *checker) claim() error {
	var err error
	c.keyA, err = newDeployKey(filepath.Join(c.temp, "keys"), "deploy-a")
	if err != nil {
		return err
	}
	c.keyB, err = newDeployKey(filepath.Join(c.temp, "keys"), "deploy-b")
	if err != nil {
		return err
	}
	err = c.useDeployKey(c.keyA)
	if err != nil {
		return err
	}
	c.root1, err = c.keys(c.app, "root", "new", "r1")
	if err != nil {
		return err
	}
	if c.root1 == "" {
		return errors.New("ghost root new did not name the root it made")
	}
	for _, n := range c.nodes() {
		err = c.boot(n)
		if err != nil {
			return err
		}
	}
	for _, n := range c.nodes() {
		err = c.waitListening(n)
		if err != nil {
			return err
		}
	}
	c.step("ok  two nodes booted from the image with no key list")
	for _, n := range c.nodes() {
		code, err := n.code()
		if err != nil {
			return err
		}
		_, err = c.run(c.app, "enrol", "--host", n.name, "--code", code, "--json")
		if err != nil {
			return err
		}
		_, err = c.expectTrust(n, 1, []string{c.root1}, c.keyA)
		if err != nil {
			return err
		}
	}
	c.step("ok  both nodes claimed with the codes on their consoles: they trust root R1 and deploy key A")
	_, err = c.deploy()
	if err != nil {
		return err
	}
	c.step("ok  deployed with deploy key A")
	return nil
}

// overlap adds deploy key B and root R2 to the list, beside A and R1, and
// deploys with A, which gives the nodes the new list.
func (c *checker) overlap() error {
	_, err := c.keys(c.app, "keys", "add", "--label", c.keyB.label, c.keyB.encoded())
	if err != nil {
		return err
	}
	c.root2, err = c.keys(c.app, "root", "add", "--root", "r1", "r2")
	if err != nil {
		return err
	}
	if c.root2 == "" {
		return errors.New("ghost root add did not name the root it made")
	}
	_, err = c.deploy()
	if err != nil {
		return err
	}
	for _, n := range c.nodes() {
		_, err = c.expectTrust(n, 3, []string{c.root1, c.root2}, c.keyA)
		if err != nil {
			return err
		}
	}
	// Keep this machine's state as it is now, the last time R1 could sign
	// the list, to try the nodes with later.
	err = copyFile(filepath.Join(c.temp, "list-v3.json"), filepath.Join(c.secrets, "keys", "operator.json"))
	if err != nil {
		return err
	}
	err = copyDir(filepath.Join(c.temp, "stale-secrets"), c.secrets)
	if err != nil {
		return err
	}
	c.step("ok  overlap: a deploy with A gave both nodes version 3 of the list, adding deploy key B and root R2")
	return nil
}

// switchKeys has ghost use deploy key B, and each node make a new key of
// its own, whose certificate B signs.
func (c *checker) switchKeys() error {
	err := c.useDeployKey(c.keyB)
	if err != nil {
		return err
	}
	for _, n := range c.nodes() {
		before, err := c.status(n)
		if err != nil {
			return err
		}
		_, err = c.run(c.app, "enrol", "--host", n.name, "--rekey", "--json")
		if err != nil {
			return err
		}
		after, err := c.expectTrust(n, 3, []string{c.root1, c.root2}, c.keyB)
		if err != nil {
			return err
		}
		if after.Trust.NodeKey == "" || after.Trust.NodeKey == before.Trust.NodeKey {
			return fmt.Errorf("%s kept node key %s through a rekey", n.name, before.Trust.NodeKey)
		}
	}
	c.step("ok  switch: ghost uses deploy key B, and each node made a new key, with a certificate B signed")
	_, err = c.deploy()
	if err != nil {
		return err
	}
	c.step("ok  deployed with deploy key B")
	return nil
}

// retire removes deploy key A and root R1 from the list, signed by R2, and
// deploys, which gives the nodes the list.
func (c *checker) retire() error {
	_, err := c.keys(c.app, "keys", "remove", "--root", "r2", "deploy")
	if err != nil {
		return err
	}
	_, err = c.keys(c.app, "root", "remove", "--root", "r2", "r1")
	if err != nil {
		return err
	}
	_, err = c.deploy()
	if err != nil {
		return err
	}
	for _, n := range c.nodes() {
		_, err = c.expectTrust(n, 5, []string{c.root2}, c.keyB)
		if err != nil {
			return err
		}
	}
	c.step("ok  retire: both nodes took version 5 of the list, signed by R2, without deploy key A or root R1")
	return nil
}

// refusals checks that the nodes no longer take deploy key A, an older
// list, or a newer list signed by R1, while B still works.
func (c *checker) refusals() error {
	for _, n := range c.nodes() {
		status, _, err := c.call(n, c.keyB, http.MethodGet, "/v1/status", nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("%s answered deploy key B with HTTP %d", n.name, status)
		}
		err = c.expectRefused(n, c.keyA)
		if err != nil {
			return err
		}
	}
	c.step("ok  both nodes refuse deploy key A for status, rekey, restart, settings and key lists")

	// The current list again changes nothing, which shows the nodes take
	// lists from this client.
	for _, n := range c.nodes() {
		status, _, err := c.putKeyList(n, filepath.Join(c.secrets, "keys", "operator.json"))
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("%s answered the list it holds with HTTP %d", n.name, status)
		}
		status, _, err = c.putKeyList(n, filepath.Join(c.temp, "list-v3.json"))
		if err != nil {
			return err
		}
		if status != http.StatusForbidden {
			return fmt.Errorf("%s answered version 3 of the list with HTTP %d, want 403", n.name, status)
		}
	}
	c.step("ok  both nodes refuse version 3 of the list, older than theirs")

	// R1, removed but not yet destroyed, signs three more versions from the
	// state kept at version 3: version 6, newer than the nodes'.
	stale := filepath.Join(c.temp, "stale")
	err := c.configure(stale, filepath.Join(c.temp, "stale-secrets"))
	if err != nil {
		return err
	}
	for i := range 3 {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		_, err = c.keys(stale, "keys", "add", "--label", fmt.Sprintf("stale-%d", i), "--root", "r1", keys.Ed25519Key(public).String())
		if err != nil {
			return err
		}
	}
	for _, n := range c.nodes() {
		status, _, err := c.putKeyList(n, filepath.Join(c.temp, "stale-secrets", "keys", "operator.json"))
		if err != nil {
			return err
		}
		if status != http.StatusForbidden {
			return fmt.Errorf("%s answered version 6 of the list, signed by retired root R1, with HTTP %d, want 403", n.name, status)
		}
		_, err = c.expectTrust(n, 5, []string{c.root2}, c.keyB)
		if err != nil {
			return err
		}
	}
	c.step("ok  both nodes refuse version 6 of the list, signed by retired root R1")
	return nil
}

// rollbackAndRestart rolls each node back, and stops and starts one, and
// checks that what they trust is unchanged.
func (c *checker) rollbackAndRestart() error {
	for _, n := range c.nodes() {
		before, err := c.status(n)
		if err != nil {
			return err
		}
		_, err = c.run(c.app, "rollback", "--host", n.name)
		if err != nil {
			return err
		}
		after, err := c.expectTrust(n, 5, []string{c.root2}, c.keyB)
		if err != nil {
			return err
		}
		if after.Current != before.Previous {
			return fmt.Errorf("%s runs %s after a rollback, want %s", n.name, after.Current, before.Previous)
		}
	}
	c.step("ok  rolled back with deploy key B; the nodes still trust only R2 and B")

	n := c.nodeB
	before, err := c.status(n)
	if err != nil {
		return err
	}
	err = n.vm.shutdown()
	if err != nil {
		return err
	}
	err = c.boot(n)
	if err != nil {
		return err
	}
	err = c.waitReady(n)
	if err != nil {
		return err
	}
	after, err := c.expectTrust(n, 5, []string{c.root2}, c.keyB)
	if err != nil {
		return err
	}
	if after.Trust.NodeKey != before.Trust.NodeKey || after.Current != before.Current {
		return fmt.Errorf("%s came back with node key %s and release %s, want %s and %s", n.name, after.Trust.NodeKey, after.Current, before.Trust.NodeKey, before.Current)
	}
	c.step("ok  %s kept its new key, its list and its release through a restart", n.name)
	return nil
}

func (c *checker) step(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	fmt.Println(line)
	fmt.Fprintln(c.log, line)
}

func (c *checker) pause(d time.Duration) error {
	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case <-time.After(d):
		return nil
	}
}
