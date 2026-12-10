// Command check-deploy boots a copy of the image in QEMU and exercises a node
// through ghost. Run it from the repository root.
//
// The essential checks show each feature working once on the real image: a
// new node with no settings and no release, enrolment, deploys, the private
// address, a background service, changed settings, ghost restart with the
// time it took, everything kept across that restart, and a clean power off.
// What the unit tests already show, such as rejected releases and rollback,
// is left to -extended.
//
// With -extended it also checks a rejected release, rollback and pruning
// through ghost, the proxy's confinement, upgrades GoHost and the kernel,
// each with a restart, upgrades from a local release feed and its refusals,
// and checks what goes wrong, for a large change: a
// service release rejected and rolled back, a crashing release, recovery
// from a bad boot by rollback and by deploy, interrupted uploads, a power
// cut and a crash during a slow health check, and claims a node from an image
// that carries no key list with the code on its console.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

const (
	// appName is the app the check tells its node to run. An image is built
	// for no app in particular.
	appName  = "app"
	logDir   = "output/log"
	ghostLog = logDir + "/check-deploy.log"
	// defaultKeyList is the project's signed key list, which make image
	// builds into an image unless NODE_LIST names another.
	defaultKeyList = "keys/operator.json"
	hostName       = "check"
	// privateAddress is the node's address on its second network card, which
	// QEMU puts on a network of its own.
	privateNetwork = "10.99.0.0/24"
	privateAddress = "10.99.0.15"
	// Every wait and timeout here is as short as a passing run allows. Raise
	// one only if it causes a failure. A boot takes about 3s.
	bootTimeout  = 15 * time.Second
	crashTimeout = 20 * time.Second
	// GoHost gives the app 5s to stop and its log 2s to flush.
	stopTimeout = 10 * time.Second
	healthPath  = "/health"
	// healthTimeout is how long a release has to pass its health check.
	healthTimeout = "3s"
	// rejectHealthTimeout is shorter because that check is meant to fail. The
	// release must still start and answer once in that time, so that the
	// failure names its 404, and 1s was too short for that.
	rejectHealthTimeout = "2s"
	// crashAfter is how long the crashing release runs. It must pass its health
	// check first, which GoHost polls every 200ms. The app takes about 200ms
	// to listen, so 500ms left one poll in which to pass.
	crashAfter = "1s"
	// deployListening is what GoHost logs once the deploy API accepts
	// connections.
	deployListening = "GoHost deploy: serving mTLS"
)

// The slow health check case. The candidate takes longer to start than the
// running release takes to crash and restart, even after one earlier crash,
// so a restart falls inside the check. GoHost's fixed restart delays of 2s
// then 4s, and its switch back after three crashes in a minute, set these.
const (
	activeCrashAfter  = "4s"
	slowStartDelay    = "12s"
	slowHealthTimeout = "15s"
)

func main() {
	extended := flag.Bool("extended", false, "also check failures, recovery, interrupted uploads and races")
	keyList := flag.String("keys", defaultKeyList, "the signed key list the image was built with")
	unclaimed := flag.String("unclaimed", "", "an image that carries no key list, which -extended claims with the code on its console")
	flag.Parse()
	if flag.NArg() != 1 || *extended && *unclaimed == "" {
		fmt.Fprintln(os.Stderr, "Usage: check-deploy [-keys LIST] IMAGE\n       check-deploy -extended [-keys LIST] -unclaimed IMAGE IMAGE")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	name := "check-deploy"
	if *extended {
		name += " -extended"
	}
	err := run(ctx, flag.Arg(0), *keyList, *unclaimed, *extended)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s failed: %v\nSee %s and %s/check-deploy-boot*.log\n", name, err, ghostLog, logDir)
		os.Exit(1)
	}
	fmt.Printf("%s passed.\n", name)
}

type status struct {
	Current      string `json:"current"`
	Previous     string `json:"previous"`
	StartupError string `json:"startup_error"`
	Restarts     uint64 `json:"restarts"`
	Activation   struct {
		SHA256 string `json:"sha256"`
		State  string `json:"state"`
		Error  string `json:"error"`
	} `json:"activation"`
	Logs []string `json:"logs"`
	// GoHost, Initramfs and Kernel are the SHA-256 of what the node booted.
	GoHost        string `json:"gohost"`
	Initramfs     string `json:"initramfs"`
	Kernel        string `json:"kernel"`
	KernelRelease string `json:"kernel_release"`
	Disk          *struct {
		Size int64 `json:"size"`
	} `json:"disk"`
	Updates *nodeUpdates `json:"updates"`
}

type checker struct {
	ctx        context.Context
	log        io.Writer
	appDir     string // temporary app that ghost builds and deploys
	secrets    string // temporary credentials folder ghost uses
	keyList    string // the signed key list the image was built with
	ghost      string
	image      string // copy of the image under test
	httpsPort  int
	deployPort int
	// privatePort reaches port 443 on the node's private address.
	privatePort int
	build       int
	nonce       string
	// enrolled is set once ghost has given the node a certificate. The node
	// keeps it on the image copy, so later boots need no enrolment.
	enrolled bool
	// healthTimeout replaces the default health check timeout when set.
	healthTimeout string
	// nodeName is the name in the node's settings, when set.
	nodeName string
	// feed serves releases to the node in the extended checks, on feedPort,
	// with a certificate from the CA in the file feedCA. With updates set,
	// the node follows the feed.
	feed     *feed
	feedPort int
	feedCA   string
	updates  bool
	// serviceDir is the background service's folder, and serviceSource the
	// Go package its executable is built from.
	serviceDir, serviceSource string
	// serviceRelease is the service release left running, with the label it
	// prints, and servicePrevious the one kept for rollback.
	serviceRelease, serviceLabel, servicePrevious string
	// extended runs the checks of failures, recovery and races as well as
	// the essential ones.
	extended bool
	// unclaimed is an image that carries no key list, which the extended
	// checks claim. claim is set on the checker for its node, which enrols by
	// claiming it with the code on its console.
	unclaimed string
	claim     bool
}

func run(ctx context.Context, image, keyList, unclaimed string, extended bool) (err error) {
	info, err := os.Stat(image)
	if err != nil {
		return fmt.Errorf("open image (run make image first): %w", err)
	}
	for _, dir := range []string{logDir, "output/tmp"} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	log, err := os.Create(ghostLog)
	if err != nil {
		return err
	}
	defer log.Close()
	// The temporary app must be inside the module to build.
	temp, err := os.MkdirTemp("output/tmp", "check-deploy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	if temp, err = filepath.Abs(temp); err != nil {
		return err
	}
	c := &checker{
		ctx: ctx, log: log,
		appDir:  filepath.Join(temp, "app"),
		secrets: filepath.Join(temp, "secrets"),
		keyList: keyList,
		ghost:   filepath.Join(temp, "ghost"),
		image:   filepath.Join(temp, "disk.img"),
		// The service's source must be inside the module to build.
		serviceDir:    filepath.Join(temp, serviceName),
		serviceSource: filepath.Join(temp, serviceName+"-source"),
		nonce:         strconv.FormatInt(time.Now().UnixNano(), 36),
		extended:      extended,
		unclaimed:     unclaimed,
	}
	c.step("Checking %s, built %s. The image itself is not changed.", image, info.ModTime().Format(time.DateTime))
	if err := c.prepare(image); err != nil {
		return err
	}
	return c.scenario()
}

// prepareSecrets gives ghost a secrets folder of its own for the check. It
// holds a copy of the operator's deploy key, and of the key list the image
// under test was built with, which must name that key. The operator's roots
// are never read.
func (c *checker) prepareSecrets() error {
	for _, dir := range []string{"", "deploy", "keys"} {
		err := os.MkdirAll(filepath.Join(c.secrets, dir), 0700)
		if err != nil {
			return err
		}
	}
	credentials, err := operator.Dir()
	if err != nil {
		return err
	}
	from := filepath.Join(credentials, "deploy", "key")
	err = copyFile(filepath.Join(c.secrets, "deploy", "key"), from)
	if err != nil {
		return fmt.Errorf("copy %s: %w", from, err)
	}
	err = copyFile(filepath.Join(c.secrets, "keys", "operator.json"), c.keyList)
	if err != nil {
		return fmt.Errorf("copy the key list %s: %w", c.keyList, err)
	}
	return nil
}

// deployPublic is the public half of the check's deploy key.
func (c *checker) deployPublic() (ed25519.PublicKey, error) {
	seed, err := os.ReadFile(filepath.Join(c.secrets, "deploy", "key"))
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the check needs a deploy key with no passphrase; run ghost passphrase --remove")
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// prepare copies the image, the credentials and the app's source, and builds
// ghost.
func (c *checker) prepare(image string) error {
	if err := copyFile(c.image, image); err != nil {
		return err
	}
	// The node starts as one made before GoHost carried GRUB's files.
	if err := useOldBootLoader(c.image); err != nil {
		return err
	}
	// The node's disk is larger than the image, as a droplet's is, so that
	// GoHost grows its partition at the first boot.
	err := os.Truncate(c.image, diskSize)
	if err != nil {
		return err
	}
	err = c.prepareSecrets()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(c.appDir, "secrets"), 0700); err != nil {
		return err
	}
	// ghost sends the app's config with every deploy.
	err = os.WriteFile(filepath.Join(c.appDir, "secrets", "app.env"), []byte("CHECK_CONFIG="+checkConfig+"\n"), 0600)
	if err != nil {
		return err
	}
	sources, err := filepath.Glob("apps/canary/*.go")
	if err != nil {
		return err
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		if err := copyFile(filepath.Join(c.appDir, filepath.Base(source)), source); err != nil {
			return err
		}
	}
	build := exec.CommandContext(c.ctx, "go", "build", "-o", c.ghost, "./ghost")
	build.Stdout, build.Stderr = c.log, c.log
	if err := build.Run(); err != nil {
		return fmt.Errorf("build ghost: %w", err)
	}
	ports, err := freePorts(3)
	if err != nil {
		return err
	}
	c.httpsPort, c.deployPort, c.privatePort = ports[0], ports[1], ports[2]
	err = c.prepareService()
	if err != nil {
		return err
	}
	if c.extended {
		err = c.startFeed()
		if err != nil {
			return err
		}
	}
	// ghost status needs the config before the first deploy.
	return c.configure("", healthPath)
}

func (c *checker) scenario() (err error) {
	// The image carries no app and no settings. Enrolling the node tells it
	// what it is, and then it has nothing to serve.
	vm, err := c.boot(1, false)
	if err != nil {
		return err
	}
	defer func() { vm.kill() }()
	err = errors.Join(c.expectUnavailable("no release has been deployed"), c.expectReleases())
	if err != nil {
		return fmt.Errorf("new node: %w", err)
	}
	c.step("ok  new node has no release and HTTPS answered 503")
	err = c.expectGrownDisk()
	if err != nil {
		return fmt.Errorf("new node: %w", err)
	}
	c.step("ok  GoHost grew the boot disk into the larger disk")

	first, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	if err := errors.Join(c.expect(first, "", "active"), c.expectReleases(first)); err != nil {
		return fmt.Errorf("first deploy: %w", err)
	}
	c.step("ok  first deploy is running")
	// The node got its private address with its first settings.
	if err := c.expectOnPrivate(first); err != nil {
		return err
	}
	c.step("ok  app answered on the private address a new node was given")

	second, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	if err := errors.Join(c.expect(second, first, "active"), c.expectReleases(second, first)); err != nil {
		return fmt.Errorf("second deploy: %w", err)
	}
	c.step("ok  second deploy is running and only two releases are kept")

	err = c.checkService()
	if err != nil {
		return err
	}
	current, previous := second, first
	if c.extended {
		err = c.checkServiceRollback()
		if err != nil {
			return err
		}
		current, err = c.checkRejectionAndRollback(second, first)
		if err != nil {
			return err
		}
	}

	err = c.expectReleaseRoot()
	if err != nil {
		return err
	}
	c.step("ok  app read its config at startup, the config was then removed, and its root has no /proc or GoHost files")
	if c.extended {
		err = expectConfinedProxy(vm.console)
		if err != nil {
			return err
		}
		c.step("ok  the proxy runs as its own user, unable to gain privileges, in a root that holds only /proxy")
	}

	// A running node keeps the settings it started with.
	c.nodeName = "check-node"
	err = errors.Join(c.configure("", healthPath), c.sendSettings("stored"))
	if err != nil {
		return fmt.Errorf("changed settings: %w", err)
	}
	c.step("ok  changed settings were stored for the next restart")

	away, err := c.restartNode(current, previous)
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	c.step("ok  ghost restart brought the node back in %.1fs with its release running", away)
	if err := expectNewBootLoader(vm.console); err != nil {
		return err
	}
	c.step("ok  GoHost installed the new grub.cfg, and the node restarted through it")
	if err := c.sendSettings("unchanged"); err != nil {
		return fmt.Errorf("after restart: %w", err)
	}
	c.step("ok  selection and settings survived the restart")
	if err := c.expectOnPrivate(current); err != nil {
		return fmt.Errorf("after restart: %w", err)
	}
	c.step("ok  app answered on the private address after the restart")
	err = c.checkServiceAfterRestart()
	if err != nil {
		return err
	}

	if c.extended {
		err = c.upgradeGoHost(current, previous)
		if err != nil {
			return fmt.Errorf("upgrade GoHost: %w", err)
		}
		c.step("ok  node restarted into an upgraded GoHost with its release running")

		err = c.upgradeKernel(current, previous)
		if err != nil {
			return fmt.Errorf("upgrade the kernel: %w", err)
		}
		c.step("ok  node restarted from a new kernel with its release running")

		err = c.failGoHostUpgrade(current, previous)
		if err != nil {
			return fmt.Errorf("upgrade to a GoHost that cannot boot: %w", err)
		}
		c.step("ok  a GoHost that could not boot fell back to the one the node had, with its release running")

		err = c.checkUpdates(current, previous)
		if err != nil {
			return fmt.Errorf("automatic upgrades: %w", err)
		}
	}

	if err := vm.shutdown(); err != nil {
		return err
	}
	c.step("ok  image powered off cleanly")
	if !c.extended {
		return nil
	}
	err = c.checkRecovery(current, previous)
	if err != nil {
		return err
	}
	return c.checkClaim(c.unclaimed)
}

// checkRejectionAndRollback deploys a release that fails its health check,
// rolls back, deploys a crashing release and then a good one, with second
// running and first kept to start. It returns the good release, which runs
// with first kept.
func (c *checker) checkRejectionAndRollback(second, first string) (string, error) {
	c.healthTimeout = rejectHealthTimeout
	bad, err := c.deploy("", "/missing")
	c.healthTimeout = ""
	if err == nil {
		return "", errors.New("a release with a failing health check was accepted")
	}
	if bad == "" {
		return "", err
	}
	state, err := c.status()
	if err != nil {
		return "", err
	}
	if state.Activation.SHA256 != bad || !strings.Contains(state.Activation.Error, "404") {
		return "", fmt.Errorf("rejected release reported %+v", state.Activation)
	}
	if err := c.expect(second, first, "rolled_back"); err != nil {
		return "", fmt.Errorf("rejected release: %w", err)
	}
	c.step("ok  failing health check was rejected")

	if err := c.configure("", healthPath); err != nil {
		return "", err
	}
	if _, err := c.run("rollback", "--host", hostName); err != nil {
		return "", err
	}
	if err := errors.Join(c.expect(first, second, "active"), c.expectReleases(first, second)); err != nil {
		return "", fmt.Errorf("rollback: %w", err)
	}
	c.step("ok  rollback switched back and removed the rejected release")

	err = c.checkCrashingRelease(first)
	if err != nil {
		return "", err
	}

	// After a crashing release, this deploy also removes it.
	last, err := c.deploy("", healthPath)
	if err != nil {
		return "", err
	}
	if err := errors.Join(c.expect(last, first, "active"), c.expectReleases(last, first)); err != nil {
		return "", fmt.Errorf("deploy after the rollback: %w", err)
	}
	c.step("ok  deploy after the rollback is running and keeps the release it replaced")
	return last, nil
}

// checkCrashingRelease deploys a release that crashes after passing its
// health check, and checks that GoHost puts previous back.
func (c *checker) checkCrashingRelease(previous string) error {
	crashing, err := c.deploy("-X main.crashAfter="+crashAfter, healthPath)
	if err != nil {
		return err
	}
	err = c.waitForRevert(crashing)
	if err != nil {
		return err
	}
	err = c.expect(previous, "", "rolled_back")
	if err != nil {
		return fmt.Errorf("crashing release: %w", err)
	}
	c.step("ok  crashing release was replaced by the previous one")
	return nil
}

// checkRecovery boots the powered-off image, running last with first kept,
// with a missing release and a damaged selection, cuts uploads off and
// power with them, and crashes a release during a slow health check.
func (c *checker) checkRecovery(last, first string) (err error) {
	// The image is not running, so its selection can be changed safely.
	err = selectMissingRelease(c.image, last, first)
	if err != nil {
		return err
	}
	vm, err := c.boot(2, false)
	if err != nil {
		return err
	}
	defer func() { vm.kill() }()
	err = c.recoverByRollback(first)
	if err != nil {
		return fmt.Errorf("recovery by rollback: %w", err)
	}
	c.step("ok  rollback recovered a missing release without a restart")
	err = vm.shutdown()
	if err != nil {
		return err
	}

	err = damageSelection(c.image, first, "")
	if err != nil {
		return err
	}
	vm, err = c.boot(3, false)
	if err != nil {
		return err
	}
	err = c.expectUnavailable("selection")
	if err != nil {
		return fmt.Errorf("bad selection: %w", err)
	}
	c.step("ok  bad selection was reported and HTTPS answered 503")

	recovered, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	if err := errors.Join(c.expect(recovered, "", "active"), c.expectReleases(recovered)); err != nil {
		return fmt.Errorf("deploy after the bad selection: %w", err)
	}
	c.step("ok  deploy recovered the image without a restart")

	// The interrupted uploads must leave both retained releases alone.
	current, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	interrupted, err := c.buildRelease("", healthPath)
	if err != nil {
		return err
	}
	err = c.dropUpload(interrupted)
	if err != nil {
		return fmt.Errorf("cut upload: %w", err)
	}
	err = errors.Join(c.expect(current, recovered, "active"), c.expectReleases(current, recovered))
	if err != nil {
		return fmt.Errorf("after the cut upload: %w", err)
	}
	c.step("ok  cut upload was rejected and both releases remain")

	upload, _, err := c.startUpload(interrupted)
	if err != nil {
		return fmt.Errorf("upload before the power cut: %w", err)
	}
	defer upload.Close()
	// Give the host time to receive what was sent.
	err = c.pause(300 * time.Millisecond)
	if err != nil {
		return err
	}
	// Stopping QEMU without a shutdown is a power cut.
	vm.kill()
	vm, err = c.boot(4, true)
	if err != nil {
		return err
	}
	err = errors.Join(c.expect(current, recovered, "active"), c.expectReleases(current, recovered))
	if err != nil {
		return fmt.Errorf("after the power cut: %w", err)
	}
	c.step("ok  both releases survived a power cut during an upload")

	err = c.deployBuilt()
	if err != nil {
		return err
	}
	err = errors.Join(c.expect(interrupted, current, "active"), c.expectReleases(interrupted, current))
	if err != nil {
		return fmt.Errorf("deploy of the interrupted release: %w", err)
	}
	c.step("ok  interrupted release deployed after the restart")

	err = c.crashDuringSlowCheck()
	if err != nil {
		return fmt.Errorf("crash during a slow health check: %w", err)
	}
	c.step("ok  running release restarted during a slow health check")
	return vm.shutdown()
}

// recoverByRollback checks a boot with a missing selected release, then rolls
// back to the previous release.
func (c *checker) recoverByRollback(previous string) error {
	err := c.expectUnavailable("release directory is unavailable")
	if err != nil {
		return err
	}
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Previous != previous {
		return fmt.Errorf("previous release is %q, want %q", state.Previous, previous)
	}
	_, err = c.run("rollback", "--host", hostName)
	if err != nil {
		return err
	}
	return errors.Join(c.expect(previous, "", "active"), c.expectReleases(previous))
}

// crashDuringSlowCheck deploys a release that crashes, then one that is slow to
// pass its health check. The first must restart and serve while the second is
// still being checked.
func (c *checker) crashDuringSlowCheck() error {
	crashing, err := c.deploy("-X main.crashAfter="+activeCrashAfter, healthPath)
	if err != nil {
		return err
	}
	c.healthTimeout = slowHealthTimeout
	defer func() { c.healthTimeout = "" }()
	slow, err := c.buildRelease("-X main.startDelay="+slowStartDelay, healthPath)
	if err != nil {
		return err
	}
	deployed := make(chan error, 1)
	go func() { deployed <- c.deployBuilt() }()

	// Polling would swamp the log.
	quiet := *c
	quiet.log = io.Discard
	checking := func() (status, bool, error) {
		state, err := quiet.status()
		same := state.Activation.SHA256 == slow && state.Activation.State == "activating"
		return state, same, err
	}
	var restarts uint64
	started := false
	for {
		select {
		case err := <-deployed:
			return fmt.Errorf("deploy finished before the running release was seen to restart: %v", err)
		default:
		}
		state, active, err := checking()
		if err != nil {
			return err
		}
		if active && !started {
			restarts, started = state.Restarts, true
		}
		if active && state.Restarts > restarts {
			// The app is briefly unavailable while it restarts.
			version, versionErr := quiet.appVersion()
			_, still, err := checking()
			if err != nil {
				return err
			}
			if still && versionErr == nil {
				if version != crashing {
					return fmt.Errorf("HTTPS served %q during the check, want %q", version, crashing)
				}
				break
			}
		}
		err = c.pause(200 * time.Millisecond)
		if err != nil {
			return err
		}
	}
	err = <-deployed
	if err != nil {
		return err
	}
	return errors.Join(c.expect(slow, crashing, "active"), c.expectReleases(slow, crashing))
}

// sendSettings enrols the node again, which renews its certificate and sends
// the settings in ghost.json, and checks what the node did with them.
func (c *checker) sendSettings(want string) error {
	output, err := c.run("enrol", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	var reply struct {
		Settings string `json:"settings"`
	}
	err = json.Unmarshal(output, &reply)
	if err != nil {
		return fmt.Errorf("read enrol output: %w", err)
	}
	if reply.Settings != want {
		return fmt.Errorf("the node reported its settings as %q, want %q", reply.Settings, want)
	}
	return nil
}

func (c *checker) step(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	fmt.Println(line)
	fmt.Fprintln(c.log, line)
}

// configure writes the temporary app's ghost.json and its Makefile. Its only
// host is the local image, so the check can never deploy anywhere else.
func (c *checker) configure(ldflags, health string) error {
	// The node serves the address ghost reaches it on, which is the default.
	node := map[string]any{
		"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort)), "debug": true,
		"private": privateAddress + privateNetwork[strings.Index(privateNetwork, "/"):],
	}
	if c.nodeName != "" {
		node["name"] = c.nodeName
	}
	if c.updates {
		node["update_channel"] = feedChannel
		node["update_window"] = updateWindow(time.Now())
		node["update_urls"] = []string{feedURL}
		node["update_ca"] = c.feedCA
	}
	data, err := json.MarshalIndent(map[string]any{
		"schema":  1,
		"name":    appName,
		"hosts":   map[string]any{hostName: node},
		"secrets": c.secrets,
		"health":  map[string]string{"path": health, "timeout": cmp.Or(c.healthTimeout, healthTimeout)},
	}, "", "  ")
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(c.appDir, "secrets", "ghost.json"), data, 0600)
	if err != nil {
		return err
	}
	// ghost builds the app with make ghost-build. The build number gives
	// every release its own hash.
	return writeMakefile(c.appDir, ".", fmt.Sprintf("-s -w -X main.build=%s-%d %s", c.nonce, c.build, ldflags))
}

// writeMakefile writes a Makefile in dir whose ghost-build target builds the
// Go package at source, relative to dir, to bin/app with ldflags.
func writeMakefile(dir, source, ldflags string) error {
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tcd '%s' && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='%s' -o '$(CURDIR)/bin/app' .\n", source, ldflags)
	return os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0644)
}

// run runs ghost in the temporary app and returns its standard output.
func (c *checker) run(args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(c.ctx, c.ghost, args...)
	cmd.Dir = c.appDir
	cmd.Stdout = io.MultiWriter(&stdout, c.log)
	cmd.Stderr = io.MultiWriter(&stderr, c.log)
	fmt.Fprintf(c.log, "$ ghost %s\n", strings.Join(args, " "))
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s: %w: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// deploy builds and deploys a new release. It returns the release ID whenever
// the build succeeded, even if the deploy then failed.
func (c *checker) deploy(ldflags, health string) (string, error) {
	id, err := c.buildRelease(ldflags, health)
	if err != nil {
		return "", err
	}
	return id, c.deployBuilt()
}

// buildRelease builds a new signed release and returns its ID.
func (c *checker) buildRelease(ldflags, health string) (string, error) {
	c.build++
	if err := c.configure(ldflags, health); err != nil {
		return "", err
	}
	// Build separately so a build failure cannot pass for a rejected release.
	output, err := c.run("build", "--json")
	if err != nil {
		return "", err
	}
	var manifest struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal(output, &manifest); err != nil {
		return "", fmt.Errorf("read build output: %w", err)
	}
	return manifest.SHA256, nil
}

// deployBuilt deploys the release that was built last.
func (c *checker) deployBuilt() error {
	_, err := c.run("deploy", "--host", hostName, "--no-build", "--allow-dirty")
	return err
}

func (c *checker) status() (status, error) {
	var state status
	output, err := c.run("status", "--host", hostName, "--json")
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(output, &state)
}

// diskSize is the size of the test node's disk, larger than the image's
// 32 MiB, and small enough that the checks that rewrite the image stay quick.
const diskSize = 128 << 20

// expectGrownDisk checks that GoHost grew the boot disk's filesystem past
// the image's 31 MiB partition into the larger test disk.
func (c *checker) expectGrownDisk() error {
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Disk == nil {
		return errors.New("status gave no disk")
	}
	if state.Disk.Size < 100<<20 {
		return fmt.Errorf("the boot disk's filesystem is %d MiB, not grown into the %d MiB disk", state.Disk.Size>>20, diskSize>>20)
	}
	return nil
}

// expect checks the host's releases and that the app serving HTTPS is current.
func (c *checker) expect(current, previous, activation string) error {
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Current != current || state.Previous != previous || state.Activation.State != activation {
		return fmt.Errorf("current %q, previous %q, state %q; want %q, %q, %q",
			state.Current, state.Previous, state.Activation.State, current, previous, activation)
	}
	version, err := c.appVersion()
	if err != nil {
		return err
	}
	if version != current {
		return fmt.Errorf("HTTPS served release %q, want %q", version, current)
	}
	return nil
}

func (c *checker) expectReleases(want ...string) error {
	output, err := c.run("status", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	var list struct {
		Releases []string `json:"releases"`
	}
	err = json.Unmarshal(output, &list)
	if err != nil {
		return err
	}
	got := list.Releases
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("host keeps releases %q, want %q", got, want)
	}
	return nil
}

// expectUnavailable checks that no release is running and that the startup
// error contains reason.
func (c *checker) expectUnavailable(reason string) error {
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Current != "" || state.Activation.State != "unavailable" || !strings.Contains(state.StartupError, reason) {
		return fmt.Errorf("current %q, state %q, startup error %q", state.Current, state.Activation.State, state.StartupError)
	}
	_, err = c.appVersion()
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		return fmt.Errorf("want HTTP 503 from the app, got %v", err)
	}
	return nil
}

// damageSelection makes the release selection in a stopped disk image
// unreadable.
func damageSelection(image, current, previous string) error {
	return rewriteSelection(image, current, previous, "!"+current[1:])
}

// selectMissingRelease makes the selection in a stopped disk image name a
// release the image does not have, and keeps the previous release.
func selectMissingRelease(image, current, previous string) error {
	first := "0"
	if strings.HasPrefix(current, first) {
		first = "1"
	}
	return rewriteSelection(image, current, previous, first+current[1:])
}

// rewriteSelection changes the current release in a stopped disk image's
// selection. The replacement must be as long as current. Rewriting the file's
// contents in place leaves the filesystem consistent.
func rewriteSelection(image, current, previous, replacement string) error {
	data, err := os.ReadFile(image)
	if err != nil {
		return err
	}
	selection := []byte(current + "\n" + previous + "\n")
	if !bytes.Contains(data, selection) {
		return errors.New("could not find the release selection in the image")
	}
	changed := []byte(replacement + "\n" + previous + "\n")
	return os.WriteFile(image, bytes.ReplaceAll(data, selection, changed), 0600)
}

// waitForRevert waits for GoHost to replace a crashing release and checks that
// its logs explain why.
func (c *checker) waitForRevert(id string) error {
	deadline := time.Now().Add(crashTimeout)
	for {
		state, err := c.status()
		if err != nil {
			return err
		}
		if state.Activation.SHA256 == id && state.Activation.State == "rolled_back" {
			logs := strings.Join(state.Logs, "\n")
			for _, want := range []string{"[" + id[:12] + "] ", "test crash after " + crashAfter, "crashed 3 times"} {
				if !strings.Contains(logs, want) {
					return fmt.Errorf("status logs do not contain %q", want)
				}
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("crashing release was not replaced within %s", crashTimeout)
		}
		if err := c.pause(200 * time.Millisecond); err != nil {
			return err
		}
	}
}

func (c *checker) pause(d time.Duration) error {
	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// appVersion asks the running app for its release hash over HTTPS.
func (c *checker) appVersion() (string, error) {
	return c.appVersionOn(c.httpsPort)
}

// expectOnPrivate checks that the app answers on the node's private address,
// which only a second network card that GoHost configured can carry.
func (c *checker) expectOnPrivate(release string) error {
	version, err := c.appVersionOn(c.privatePort)
	if err != nil {
		return fmt.Errorf("private address: %w", err)
	}
	if version != release {
		return fmt.Errorf("private address: the app is release %s, want %s", version, release)
	}
	return nil
}

// checkConfig is the value of CHECK_CONFIG in the app's config.
const checkConfig = "sent-with-deploy"

// expectReleaseRoot checks what the running app read and can reach: it read
// its config when it started, GoHost removed the config soon after, and its
// root holds neither /proc nor GoHost's own files.
func (c *checker) expectReleaseRoot() error {
	const want = "config=absent proc=absent private=absent"
	// The config is removed ten seconds after the app starts.
	deadline := time.Now().Add(15 * time.Second)
	for {
		home, err := c.appHomeOn(c.httpsPort)
		if err != nil {
			return fmt.Errorf("release root: %w", err)
		}
		if home.Config != checkConfig {
			return fmt.Errorf("release root: the app read CHECK_CONFIG %q at startup, want %q", home.Config, checkConfig)
		}
		if home.Root == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("release root: the app has %q, want %q", home.Root, want)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// appHome is what the app reports at /info.
type appHome struct {
	AppVersion string `json:"app_version"`
	Config     string `json:"config"`
	Root       string `json:"root"`
}

// appVersionOn asks for it through the local port that QEMU forwards to one of
// the node's addresses.
func (c *checker) appVersionOn(port int) (string, error) {
	home, err := c.appHomeOn(port)
	return home.AppVersion, err
}

// appHomeOn asks for the app's /info through the local port that QEMU
// forwards to one of the node's addresses.
func (c *checker) appHomeOn(port int) (appHome, error) {
	var home appHome
	// The node serves the certificate ghost enrol signed for it with the
	// deploy key.
	public, err := c.deployPublic()
	if err != nil {
		return home, err
	}
	transport := &http.Transport{TLSClientConfig: deploykey.NodeClient([]ed25519.PublicKey{public}, "127.0.0.1")}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
	request, err := http.NewRequestWithContext(c.ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/info", port), nil)
	if err != nil {
		return home, err
	}
	response, err := client.Do(request)
	if err != nil {
		return home, fmt.Errorf("request the app: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return home, fmt.Errorf("app returned HTTP %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&home); err != nil {
		return home, fmt.Errorf("decode app response: %w", err)
	}
	return home, nil
}

type machine struct {
	cmd     *exec.Cmd
	monitor io.WriteCloser
	console string
	exited  chan struct{}
	err     error
}

// boot starts QEMU and waits for the deploy API and, when serving is true,
// for the app.
func (c *checker) boot(number int, serving bool) (*machine, error) {
	vm := &machine{console: fmt.Sprintf("%s/check-deploy-boot%d.log", logDir, number), exited: make(chan struct{})}
	vm.cmd = exec.CommandContext(c.ctx, "qemu-system-x86_64",
		// No -no-reboot: ghost upgrade restarts the node, which must boot again.
		"-accel", "tcg", "-m", "512M", "-display", "none",
		"-drive", "file="+c.image+",format=raw,if=virtio",
		"-device", "virtio-rng-pci",
		"-nic", fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:443,hostfwd=tcp:127.0.0.1:%d-:44678%s", c.httpsPort, c.deployPort, c.feedForward()),
		// A second card, which is eth1 as it comes second. Nothing answers
		// DHCP for the node here: GoHost sets the address from its settings.
		"-nic", fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci,net=%s,hostfwd=tcp:127.0.0.1:%d-%s:443", privateNetwork, c.privatePort, privateAddress),
		"-serial", "file:"+vm.console,
		"-monitor", "stdio")
	vm.cmd.Stderr = c.log
	// An earlier run's console would look like this boot's until QEMU replaced it.
	err := os.Remove(vm.console)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if vm.monitor, err = vm.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	if err := vm.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start QEMU: %w", err)
	}
	go func() {
		vm.err = vm.cmd.Wait()
		close(vm.exited)
	}()
	// Failures are expected while booting, so only the last one is reported.
	ready := *c
	ready.log = io.Discard
	deadline := time.Now().Add(bootTimeout)
	for {
		// A connection made before the guest is listening can stall for
		// seconds, so wait for the console first.
		err := vm.listening()
		if err == nil && !c.enrolled {
			// A failure here would not mend itself, and trying again could
			// ask for a passphrase each time.
			err = c.enrol(vm)
			if err != nil {
				vm.kill()
				return nil, fmt.Errorf("enrol the node on boot %d: %w", number, err)
			}
		}
		if err == nil {
			_, err = ready.status()
		}
		if err == nil && serving {
			_, err = ready.appVersion()
		}
		if err == nil {
			fmt.Fprintf(c.log, "ok  boot %d is ready\n", number)
			return vm, nil
		}
		select {
		case <-vm.exited:
			return nil, fmt.Errorf("QEMU stopped during boot %d: %v", number, vm.err)
		default:
		}
		if time.Now().After(deadline) {
			vm.kill()
			return nil, fmt.Errorf("boot %d was not ready within %s: %w", number, bootTimeout, err)
		}
		if err := c.pause(200 * time.Millisecond); err != nil {
			vm.kill()
			return nil, err
		}
	}
}

// nodeKey matches the line on which GoHost prints its key's fingerprint.
var nodeKey = regexp.MustCompile(`GoHost identity: node key (SHA256:[A-Za-z0-9+/]+)`)

// enrol gives the node a certificate for its own key, as a new node needs
// before ghost will talk to it. The fingerprint comes from the console, where
// a person would read it. ghost signs its certificate with the deploy key.
func (c *checker) enrol(vm *machine) error {
	if c.claim {
		return c.claimNode(vm)
	}
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	found := nodeKey.FindSubmatch(console)
	if found == nil {
		return errors.New("the console does not show the node's key")
	}
	if !bytes.Contains(console, []byte("this node has no settings")) {
		return errors.New("the console does not say that the new node has no settings")
	}
	output, err := c.run("enrol", "--host", hostName, "--fingerprint", string(found[1]), "--json")
	if err != nil {
		return err
	}
	if !bytes.Contains(output, []byte(`"settings":"applied"`)) {
		return fmt.Errorf("the new node did not apply its settings: %s", bytes.TrimSpace(output))
	}
	c.enrolled = true
	fmt.Fprintf(c.log, "node key %s\n", found[1])
	c.step("ok  node enrolled and told to run %s", appName)
	return nil
}

// listening returns an error until the console reports the deploy API.
func (vm *machine) listening() error {
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte(deployListening)) {
		return errors.New("the console does not report the deploy API yet")
	}
	return nil
}

// shutdown presses the power button and waits for GoHost to power off.
func (vm *machine) shutdown() error {
	if _, err := io.WriteString(vm.monitor, "system_powerdown\n"); err != nil {
		return fmt.Errorf("press the power button: %w", err)
	}
	select {
	case <-vm.exited:
	case <-time.After(stopTimeout):
		return fmt.Errorf("GoHost did not power off within %s", stopTimeout)
	}
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte("GoHost init: powering off")) {
		return errors.New("QEMU stopped without GoHost powering off")
	}
	return nil
}

// kill stops QEMU if it is still running. It is safe on a nil machine.
func (vm *machine) kill() {
	if vm == nil {
		return
	}
	_ = vm.cmd.Process.Kill()
	<-vm.exited
}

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

// freePorts finds unused loopback ports, so the check can run beside an image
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
