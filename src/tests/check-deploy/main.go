// Command check-deploy boots a copy of the image in QEMU and exercises a node
// through ghost. Run it from the repository root.
//
// The essential checks show each feature working once on the real image: a
// new node with no settings and no release, enrolment, deploys, the private
// address, a background service, the proxy's confinement, changed settings,
// ghost restart with the time it took through the new grub.cfg, everything
// kept across that restart, and a clean power off. What the unit tests
// already show is left to the groups that -check names, each for a kind of
// change, run after the essential checks:
//
//   - upgrade: the kernel and GoHost upgraded together with ghost upgrade,
//     and upgrades from a local release feed and its refusals, including a
//     release that cannot boot. For a change to boot, GRUB, the system
//     upload or the update client.
//
//   - recovery: a rejected release and service release, rollback and
//     pruning through ghost, a crashing release, recovery from a bad boot by
//     rollback and by deploy, interrupted uploads, a power cut and a crash
//     during a slow health check. For a change to activation or uploads.
//
//   - claim: a node from an image that carries no key list, claimed with the
//     code on its console. For a change to claiming or enrolment. Alone, it
//     runs without the essential checks.
//
//   - git: the git helper built in apps/ghostgit/git and ghostgit deployed
//     to a node with a volume, then clones and pushes through it with this
//     machine's git, one push past the proxy's default request limit. It runs
//     alone, without the essential checks, and -check all leaves it out.
//
//   - previous: boot a tagged image without modifying its boot loader, deploy
//     an app and upgrade to the current build. Run with make check-previous.
//
// -check all skips git and previous, which each require their own inputs.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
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
	// qemuHost is the address the node sees ghost connect from through
	// QEMU's port forwards.
	qemuHost = "10.0.2.2"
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
)

// The groups of checks that -check can name, beside the essential ones.
const (
	groupUpgrade  = "upgrade"
	groupRecovery = "recovery"
	groupClaim    = "claim"
	groupGit      = "git"
	groupPrevious = "previous"
)

var allGroups = []string{groupUpgrade, groupRecovery, groupClaim}

// parseGroups reads -check: groups separated by commas, or all, or nothing
// for the essential checks alone.
func parseGroups(text string) (map[string]bool, error) {
	groups := map[string]bool{}
	if text == "" {
		return groups, nil
	}
	for _, name := range strings.Split(text, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "all":
			for _, group := range allGroups {
				groups[group] = true
			}
		case slices.Contains(allGroups, name) || name == groupGit || name == groupPrevious:
			groups[name] = true
		default:
			return nil, fmt.Errorf("no group of checks %q: choose from %s, %s, previous, or all", name, strings.Join(allGroups, ", "), groupGit)
		}
	}
	if groups[groupPrevious] && len(groups) != 1 {
		return nil, errors.New("the previous group runs alone")
	}
	return groups, nil
}

func main() {
	check := flag.String("check", "", "groups of checks to run beside the essential ones, separated by commas: "+strings.Join(allGroups, ", ")+", git, previous, or all")
	keyList := flag.String("keys", defaultKeyList, "the signed key list the image was built with")
	unclaimed := flag.String("unclaimed", "", "an image that carries no key list, which the claim group claims with the code on its console")
	volume := flag.String("volume", "", "an empty ext4 disk image, which the node gets a copy of as an attached volume; without it the volume checks are skipped")
	flag.Parse()
	groups, err := parseGroups(*check)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if flag.NArg() != 1 || groups[groupClaim] && *unclaimed == "" {
		fmt.Fprintln(os.Stderr, "Usage: check-deploy [-check GROUPS] [-keys LIST] [-unclaimed IMAGE] IMAGE\n       The claim group needs -unclaimed.")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	name := "check-deploy"
	if *check != "" {
		name += " -check " + *check
	}
	err = run(ctx, flag.Arg(0), *keyList, *unclaimed, *volume, groups)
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
	// Volume is the volume the running release keeps its data on.
	Volume *struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		Free int64  `json:"free"`
	} `json:"volume"`
	// GoHost, Initramfs and Kernel are the SHA-256 of what the node booted.
	GoHost        string `json:"gohost"`
	Initramfs     string `json:"initramfs"`
	Kernel        string `json:"kernel"`
	KernelRelease string `json:"kernel_release"`
	Disk          *struct {
		Size int64 `json:"size"`
	} `json:"disk"`
	KeyLists map[string]uint64 `json:"key_lists"`
	Trust    struct {
		NodeKey           string `json:"node_key"`
		CertificateSigner string `json:"certificate_signer"`
	} `json:"trust"`
	Updates *nodeUpdates `json:"updates"`
}

type checker struct {
	// releases are the app's releases built so far, by the SHA-256 of their
	// executable, which the app reports as its version.
	releases   map[string]string
	ctx        context.Context
	log        io.Writer
	appDir     string // temporary app that ghost builds and deploys
	secrets    string // temporary credentials folder ghost uses
	keyList    string // the signed key list the image was built with
	ghost      fixture.Ghost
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
	// deployFrom is the node's deploy_from, when set.
	deployFrom []string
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
	// helperDir is the helper's folder, and helperSource the Go package its
	// executable is built from.
	helperDir, helperSource string
	// helpers are the helpers the app's ghost.json lists, once set, and
	// helperRelease and helperLabel the helper release the node has selected
	// and the label it prints.
	helpers                    []string
	helperRelease, helperLabel string
	// volumeSource is the empty ext4 image the node's volume is a copy of,
	// or "" to skip the volume checks, and volumeImage that copy, which QEMU
	// attaches as a SCSI disk. volume is the volume the app's ghost.json
	// names, once set, and volumeData what the app first reported of it.
	volumeSource, volumeImage string
	// volumeSourceBytes is the size of the volume's filesystem, which its
	// disk is volumeGrowth larger than.
	volumeSourceBytes  int64
	volume, volumeData string
	// groups are the groups of checks to run beside the essential ones.
	groups map[string]bool
	// unclaimed is an image that carries no key list, which the claim group
	// claims. claim is set on the checker for its node, which enrols by
	// claiming it with the code on its console.
	unclaimed string
	claim     bool
}

func run(ctx context.Context, image, keyList, unclaimed, volume string, groups map[string]bool) (err error) {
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
		releases: map[string]string{},
		ctx:      ctx,
		log:      work.Log,
		appDir:   filepath.Join(temp, "app"),
		secrets:  filepath.Join(temp, "secrets"),
		keyList:  keyList,
		ghost:    fixture.Ghost{Path: filepath.Join(temp, "ghost")},
		image:    filepath.Join(temp, "disk.img"),
		// The service's source must be inside the module to build.
		serviceDir:    filepath.Join(temp, serviceName),
		serviceSource: filepath.Join(temp, serviceName+"-source"),
		helperDir:     filepath.Join(temp, helperName),
		volumeSource:  volume,
		volumeImage:   filepath.Join(temp, "volume.img"),
		helperSource:  filepath.Join(temp, helperName+"-source"),
		nonce:         strconv.FormatInt(time.Now().UnixNano(), 36),
		groups:        groups,
		unclaimed:     unclaimed,
	}
	c.step("Checking %s, built %s. The image itself is not changed.", image, info.ModTime().Format(time.DateTime))
	if err := c.prepare(image); err != nil {
		return err
	}
	return c.scenario()
}

// prepare copies the image, the credentials and the app's source, and builds
// ghost.
func (c *checker) prepare(image string) error {
	if err := fixture.CopyFile(c.image, image); err != nil {
		return err
	}
	if c.volumeSource != "" {
		err := fixture.CopyFile(c.volumeImage, c.volumeSource)
		if err != nil {
			return fmt.Errorf("copy the volume (run make image first): %w", err)
		}
		// The disk is made larger than its filesystem, as a volume resized
		// at its host is, for GoHost to grow the filesystem when it mounts it.
		info, err := os.Stat(c.volumeImage)
		if err != nil {
			return err
		}
		c.volumeSourceBytes = info.Size()
		err = os.Truncate(c.volumeImage, c.volumeSourceBytes+volumeGrowth)
		if err != nil {
			return fmt.Errorf("grow the volume's disk: %w", err)
		}
	}
	// The previous-release check must boot the actual tagged disk.
	if !c.groups[groupPrevious] {
		if err := useOldBootLoader(c.image); err != nil {
			return err
		}
	}
	// The node's disk is larger than the image, as a droplet's is, so that
	// GoHost grows its partition at the first boot.
	err := os.Truncate(c.image, fixture.DiskSize)
	if err != nil {
		return err
	}
	err = fixture.CopyCredentials(c.secrets, c.keyList)
	if err != nil {
		return err
	}
	if err := fixture.CopySource(c.appDir, "apps/canary"); err != nil {
		return err
	}
	// ghost sends the app's config with every deploy.
	err = os.WriteFile(filepath.Join(c.appDir, "secrets", "app.env"), []byte("CHECK_CONFIG="+checkConfig+"\n"), 0600)
	if err != nil {
		return err
	}
	if err := c.ghost.Build(c.ctx, c.log); err != nil {
		return err
	}
	ports, err := qemu.FreePorts(3)
	if err != nil {
		return err
	}
	c.httpsPort, c.deployPort, c.privatePort = ports[0], ports[1], ports[2]
	err = c.prepareService()
	if err != nil {
		return err
	}
	err = c.prepareHelper()
	if err != nil {
		return err
	}
	if c.groups[groupUpgrade] {
		err = c.startFeed()
		if err != nil {
			return err
		}
	}
	// ghost status needs the config before the first deploy.
	return c.configure("", healthPath)
}

// scenario runs the essential checks and the groups chosen. The claim group
// alone needs nothing from the essential checks, so it runs without them.
func (c *checker) scenario() (err error) {
	if c.groups[groupPrevious] {
		return c.checkPrevious()
	}
	if c.groups[groupGit] {
		if len(c.groups) != 1 {
			return errors.New("the git group runs alone")
		}
		return c.checkGit()
	}
	if len(c.groups) == 1 && c.groups[groupClaim] {
		return c.checkClaim(c.unclaimed)
	}
	// The image carries no app and no settings. Enrolling the node tells it
	// what it is, and then it has nothing to serve.
	vm, err := c.boot(1, false)
	if err != nil {
		return err
	}
	defer vm.Kill()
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
	err = c.checkHelperDeploy(first)
	if err != nil {
		return fmt.Errorf("helper: %w", err)
	}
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
	err = c.checkHelper()
	if err != nil {
		return fmt.Errorf("helper: %w", err)
	}
	// The last build is the running release, so a deploy with no build
	// changes only its host's volume.
	err = c.checkVolumeMissing(second)
	if err != nil {
		return fmt.Errorf("volume: %w", err)
	}
	err = c.checkVolume(second)
	if err != nil {
		return fmt.Errorf("volume: %w", err)
	}

	err = c.checkService()
	if err != nil {
		return err
	}
	current, previous := second, first
	if c.groups[groupRecovery] {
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
	// The proxy reports how it runs on the console, so this costs no time.
	err = expectConfinedProxy(vm.Console)
	if err != nil {
		return err
	}
	c.step("ok  the manager and proxy have separate users and roots, both with no_new_privs")

	// A running node keeps the settings it started with. It refuses a
	// deploy_from that leaves out the address ghost connects from.
	c.nodeName = "check-node"
	err = c.refuseLockout()
	if err != nil {
		return err
	}
	c.deployFrom = []string{qemuHost, "192.0.2.0/24"}
	err = errors.Join(c.configure("", healthPath), c.sendSettings("stored"))
	if err != nil {
		return fmt.Errorf("changed settings: %w", err)
	}
	c.step("ok  changed settings were stored for the next restart, and a deploy_from without ghost's address refused")

	away, err := c.restartNode(current, previous)
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	c.step("ok  ghost restart brought the node back in %.1fs with its release running", away)
	if err := expectNewBootLoader(vm.Console); err != nil {
		return err
	}
	c.step("ok  GoHost installed the new grub.cfg, and the node restarted through it")
	if err := c.sendSettings("unchanged"); err != nil {
		return fmt.Errorf("after restart: %w", err)
	}
	c.step("ok  selection and settings survived the restart")
	if err := c.unlock(vm.Console); err != nil {
		return err
	}
	c.step("ok  the node took deploy_from at the restart, and a knock from ghost unlock")
	if err := c.expectOnPrivate(current); err != nil {
		return fmt.Errorf("after restart: %w", err)
	}
	c.step("ok  app answered on the private address after the restart")
	err = c.checkServiceAfterRestart()
	if err != nil {
		return err
	}
	err = c.expectHelper()
	if err != nil {
		return fmt.Errorf("helper after restart: %w", err)
	}
	c.step("ok  app found its helper again after a restart")
	err = c.checkVolumeAfterRestart()
	if err != nil {
		return fmt.Errorf("volume after restart: %w", err)
	}

	if c.groups[groupUpgrade] {
		err = c.upgradeSystem(current, previous)
		if err != nil {
			return fmt.Errorf("upgrade the kernel and GoHost: %w", err)
		}
		c.step("ok  node restarted on a new kernel and GoHost, sent together, with its release running")

		err = c.checkUpdates(current, previous)
		if err != nil {
			return fmt.Errorf("automatic upgrades: %w", err)
		}
	}

	if err := vm.Shutdown(stopTimeout); err != nil {
		return err
	}
	c.step("ok  image powered off cleanly")
	if c.groups[groupRecovery] {
		err = c.checkRecovery(current, previous)
		if err != nil {
			return err
		}
	}
	if c.groups[groupClaim] {
		return c.checkClaim(c.unclaimed)
	}
	return nil
}

// refuseLockout checks that the node refuses settings whose deploy_from
// leaves out ghost's address, which ghost enrol sends only with --force.
func (c *checker) refuseLockout() error {
	c.deployFrom = []string{"192.0.2.0/24"}
	err := c.configure("", healthPath)
	if err != nil {
		return err
	}
	_, err = c.run("enrol", "--host", hostName, "--json")
	if err == nil || !strings.Contains(err.Error(), "deploy_from") {
		return fmt.Errorf("settings whose deploy_from leaves out ghost's address: %v, want them refused", err)
	}
	return nil
}

// unlock sends the node a knock with ghost unlock, and checks the node took
// it. ghost's address is in deploy_from, so the node answers either way:
// the console says whether the knock let it in.
func (c *checker) unlock(console string) error {
	_, err := c.run("unlock", "--host", hostName, "--for", "1m", "--json")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(console)
	if err != nil {
		return err
	}
	if !bytes.Contains(data, []byte("unlocked the deploy API for "+qemuHost)) {
		return fmt.Errorf("the node did not take the knock from ghost unlock; see %s", filepath.Base(console))
	}
	return nil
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
	// The check reaches it from one address many times a minute, so its
	// settings lift the deploy API's limits.
	node := map[string]any{
		"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort)), "https": qemu.Host, "debug": true, "relax_limits": true,
		"private": privateAddress + privateNetwork[strings.Index(privateNetwork, "/"):],
	}
	if c.nodeName != "" {
		node["name"] = c.nodeName
	}
	if len(c.deployFrom) != 0 {
		node["deploy_from"] = c.deployFrom
	}
	if c.volume != "" {
		node["volume"] = c.volume
	}
	if c.updates {
		node["update_channel"] = feedChannel
		node["update_window"] = updateWindow(time.Now())
		node["update_urls"] = []string{feedURL}
		node["update_ca"] = c.feedCA
	}
	config := map[string]any{
		"schema":  1,
		"name":    appName,
		"hosts":   map[string]any{hostName: node},
		"secrets": c.secrets,
		"health":  map[string]string{"path": health, "timeout": cmp.Or(c.healthTimeout, healthTimeout)},
	}
	if len(c.helpers) != 0 {
		config["helpers"] = c.helpers
	}
	data, err := json.MarshalIndent(config, "", "  ")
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
	return c.ghost.Run(c.ctx, c.log, c.appDir, args...)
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
		// Release is the release's ID, which a node names it by, and SHA256
		// that of its executable.
		Release string `json:"release"`
		SHA256  string `json:"sha256"`
	}
	if err := json.Unmarshal(output, &manifest); err != nil {
		return "", fmt.Errorf("read build output: %w", err)
	}
	c.releases[manifest.SHA256] = manifest.Release
	return manifest.Release, nil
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
		return fmt.Errorf("the boot disk's filesystem is %d MiB, not grown into the %d MiB disk", state.Disk.Size>>20, fixture.DiskSize>>20)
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
	// Helpers is what each helper printed when the app ran it, as name=line.
	Helpers string `json:"helpers"`
	// Data is what the app found at /data, or "" with no volume.
	Data string `json:"data"`
}

// appVersionOn asks for it through the local port that QEMU forwards to one of
// the node's addresses. The app reports the SHA-256 of its executable, which
// is given as the ID of the release built with it.
func (c *checker) appVersionOn(port int) (string, error) {
	home, err := c.appHomeOn(port)
	return c.releaseOf(home.AppVersion), err
}

// releaseOf returns the ID of the release built with the executable whose
// SHA-256 is given, or the SHA-256 itself for one the check did not build.
func (c *checker) releaseOf(executable string) string {
	id, ok := c.releases[executable]
	if !ok {
		return executable
	}
	return id
}

// executableOf returns the SHA-256 of the executable of the release id.
func (c *checker) executableOf(id string) string {
	for executable, release := range c.releases {
		if release == id {
			return executable
		}
	}
	return id
}

// appHomeOn asks for the app's /info through the local port that QEMU
// forwards to one of the node's addresses.
func (c *checker) appHomeOn(port int) (appHome, error) {
	var home appHome
	client, err := qemu.Client(port, 3*time.Second)
	if err != nil {
		return home, err
	}
	request, err := http.NewRequestWithContext(c.ctx, http.MethodGet, "https://"+qemu.Host+"/info", nil)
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
