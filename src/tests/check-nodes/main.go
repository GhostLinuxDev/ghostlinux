// Command check-nodes boots two copies of the image in QEMU and makes them
// app nodes by ghost enrol alone. It checks the app nodes' mutual TLS, a deploy
// of the app to both, and stopping and restarting one of them. Run it from the
// repository root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"
)

const (
	logDir   = "output/log"
	ghostLog = logDir + "/check-nodes.log"
	// defaultKeyList is the project's signed key list, which make image
	// builds into an image unless NODE_LIST names another.
	defaultKeyList = "keys/operator.json"
	bootTimeout    = 2 * time.Minute
	// healthTimeout is how long a release has to pass its health check.
	healthTimeout = "15s"
	stopTimeout   = 15 * time.Second
	// deployListening is what GoHost logs once the deploy API accepts
	// connections.
	deployListening = "GoHost deploy: serving mTLS"
	// The addresses in the app nodes' certificates, which an ingress proxy
	// would reach them on.
	appAAddress = "10.0.2.110"
	appBAddress = "10.0.2.111"
)

func main() {
	keyList := flag.String("keys", defaultKeyList, "the signed key list the image was built with")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "Usage: check-nodes [-keys LIST] IMAGE")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := run(ctx, flag.Arg(0), *keyList)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-nodes failed: %v\nSee %s and %s/check-nodes-*.log\n", err, ghostLog, logDir)
		os.Exit(1)
	}
	fmt.Println("check-nodes passed.")
}

type checker struct {
	ctx     context.Context
	log     io.Writer
	secrets string // temporary credentials folder ghost uses
	keyList string // the signed key list the image was built with
	ghost   string
	// app is the temporary copy of the canary app that ghost builds and
	// deploys.
	app service
	// The two app nodes.
	appA, appB *node
	nonce      string
}

func run(ctx context.Context, image, keyList string) error {
	info, err := os.Stat(image)
	if err != nil {
		return fmt.Errorf("open image (run make image first): %w", err)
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
	// The temporary services must be inside the module to build.
	temp, err := os.MkdirTemp("output/tmp", "check-nodes-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	temp, err = filepath.Abs(temp)
	if err != nil {
		return err
	}
	c := &checker{
		ctx: ctx, log: log,
		secrets: filepath.Join(temp, "secrets"),
		keyList: keyList,
		ghost:   filepath.Join(temp, "ghost"),
		app:     service{name: "app", dir: filepath.Join(temp, "app")},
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
	return []*node{c.appA, c.appB}
}

func (c *checker) killAll() {
	for _, n := range c.nodes() {
		n.vm.kill()
	}
}

func (c *checker) scenario() error {
	err := c.bootAll()
	if err != nil {
		return err
	}
	first, err := c.setUpAppNodes()
	if err != nil {
		return fmt.Errorf("app nodes: %w", err)
	}
	second, err := c.deployAgain(first)
	if err != nil {
		return fmt.Errorf("second deploy: %w", err)
	}
	err = c.restartAppNode(second)
	if err != nil {
		return fmt.Errorf("app node restart: %w", err)
	}
	for _, n := range c.nodes() {
		err = n.vm.shutdown()
		if err != nil {
			return fmt.Errorf("%s: %w", n.name, err)
		}
	}
	c.step("ok  both nodes powered off cleanly")
	return nil
}

// setUpAppNodes enrols both app nodes and deploys the app to them. It returns
// the release.
func (c *checker) setUpAppNodes() (string, error) {
	for _, n := range []*node{c.appA, c.appB} {
		err := c.enrol(n)
		if err != nil {
			return "", err
		}
		// The node's first settings apply at once: it now wants a client
		// certificate, and has nothing to serve.
		_, err = c.get(n, false)
		if err == nil {
			return "", fmt.Errorf("%s answered a client with no certificate", n.name)
		}
		reply, err := c.get(n, true)
		if err != nil {
			return "", err
		}
		if reply.status != 503 {
			return "", fmt.Errorf("%s answered HTTP %d before its first deploy, want 503", n.name, reply.status)
		}
	}
	c.step("ok  app nodes refuse a client with no certificate and answer 503 to ingress's")

	release, err := c.deploy(&c.app)
	if err != nil {
		return "", err
	}
	for _, n := range []*node{c.appA, c.appB} {
		reply, err := c.get(n, true)
		if err != nil {
			return "", err
		}
		// The node's name comes from its settings.
		if reply.status != 200 || reply.Hostname != n.name || reply.AppVersion != release {
			return "", fmt.Errorf("%s answered %+v, want release %s", n.name, reply, release)
		}
		_, err = c.get(n, false)
		if err == nil {
			return "", fmt.Errorf("%s answered a client with no certificate", n.name)
		}
	}
	c.step("ok  one ghost deploy put the app on both app nodes, each under its own name")
	return release, nil
}

// expectRelease waits until each node serves release, under its own name,
// to a client with the ingress certificate.
func (c *checker) expectRelease(release string, nodes ...*node) error {
	for _, n := range nodes {
		err := c.waitFor(n, func() error {
			reply, err := c.get(n, true)
			if err != nil {
				return err
			}
			if reply.status != 200 || reply.Hostname != n.name || reply.AppVersion != release {
				return fmt.Errorf("%s answered %+v, want release %s", n.name, reply, release)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// deployAgain deploys a new release of the app to both app nodes in turn,
// and returns it.
func (c *checker) deployAgain(first string) (string, error) {
	second, err := c.deploy(&c.app)
	if err != nil {
		return "", err
	}
	if second == first {
		return "", errors.New("the second build of the app has the first one's hash")
	}
	err = c.expectRelease(second, c.appA, c.appB)
	if err != nil {
		return "", err
	}
	c.step("ok  a second deploy of the app reached both app nodes")
	return second, nil
}

// restartAppNode stops an app node, checks that the other carries on, and
// starts it again.
func (c *checker) restartAppNode(release string) error {
	err := c.appB.vm.shutdown()
	if err != nil {
		return err
	}
	err = c.expectRelease(release, c.appA)
	if err != nil {
		return err
	}
	c.step("ok  one app node keeps serving with the other stopped")

	err = c.boot(c.appB)
	if err != nil {
		return err
	}
	err = c.waitReady(c.appB)
	if err != nil {
		return err
	}
	// It is still an app node: its settings are on its disk.
	_, err = c.get(c.appB, false)
	if err == nil {
		return fmt.Errorf("%s answered a client with no certificate after its restart", c.appB.name)
	}
	err = c.expectRelease(release, c.appB)
	if err != nil {
		return err
	}
	c.step("ok  the restarted app node kept its settings and release")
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
