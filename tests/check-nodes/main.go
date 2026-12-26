// Command check-nodes tests enrolment, deployment and availability during one
// node's restart using two QEMU guests. Run from the repository root.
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

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
)

const (
	logDir   = "output/log"
	ghostLog = logDir + "/check-nodes.log"
	// NODE_LIST overrides the private image's default key list.
	defaultKeyList = "keys/operator.json"
	bootTimeout    = 2 * time.Minute
	// healthTimeout is how long a release has to pass its health check.
	healthTimeout = "15s"
	stopTimeout   = 15 * time.Second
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
	ghost   fixture.Ghost
	app     service
	// The two nodes of the app.
	appA, appB *node
	nonce      string
}

func run(ctx context.Context, image, keyList string) (err error) {
	info, err := os.Stat(image)
	if err != nil {
		return fmt.Errorf("open image (run make image first): %w", err)
	}
	work, err := fixture.NewWorkspace(ghostLog)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, work.Close()) }()
	temp := work.Dir
	c := &checker{
		ctx:     ctx,
		log:     work.Log,
		secrets: filepath.Join(temp, "secrets"),
		keyList: keyList,
		ghost:   fixture.Ghost{Path: filepath.Join(temp, "ghost")},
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
		n.vm.Kill()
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
		err = n.vm.Shutdown(stopTimeout)
		if err != nil {
			return fmt.Errorf("%s: %w", n.name, err)
		}
	}
	c.step("ok  both nodes powered off cleanly")
	return nil
}

func (c *checker) setUpAppNodes() (string, error) {
	for _, n := range []*node{c.appA, c.appB} {
		err := c.enrol(n)
		if err != nil {
			return "", err
		}
		// Initial settings enable HTTPS before the first release.
		reply, err := c.get(n)
		if err != nil {
			return "", err
		}
		if reply.status != 503 {
			return "", fmt.Errorf("%s answered HTTP %d before its first deploy, want 503", n.name, reply.status)
		}
	}
	c.step("ok  both nodes answer 503 before their first deploy")

	release, err := c.deploy(&c.app)
	if err != nil {
		return "", err
	}
	for _, n := range []*node{c.appA, c.appB} {
		reply, err := c.get(n)
		if err != nil {
			return "", err
		}
		// The node's name comes from its settings.
		if reply.status != 200 || reply.Hostname != n.name || reply.AppVersion != release {
			return "", fmt.Errorf("%s answered %+v, want release %s", n.name, reply, release)
		}
	}
	c.step("ok  one ghost deploy put the app on both nodes, each under its own name")
	return release, nil
}

func (c *checker) expectRelease(release string, nodes ...*node) error {
	for _, n := range nodes {
		err := n.vm.Wait(c.ctx, bootTimeout, func() error {
			reply, err := c.get(n)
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

// The remaining node must keep serving during its peer's restart.
func (c *checker) restartAppNode(release string) error {
	err := c.appB.vm.Shutdown(stopTimeout)
	if err != nil {
		return err
	}
	err = c.expectRelease(release, c.appA)
	if err != nil {
		return err
	}
	c.step("ok  one node keeps serving with the other stopped")

	err = c.boot(c.appB)
	if err != nil {
		return err
	}
	err = c.ghost.WaitStatus(c.ctx, c.appB.vm, bootTimeout, c.app.dir, c.appB.name)
	if err != nil {
		return err
	}
	err = c.expectRelease(release, c.appB)
	if err != nil {
		return err
	}
	c.step("ok  the restarted node kept its settings and release")
	return nil
}

func (c *checker) step(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	fmt.Println(line)
	fmt.Fprintln(c.log, line)
}
