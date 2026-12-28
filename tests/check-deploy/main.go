// Command check-deploy exercises a QEMU image through ghost. Run from the
// repository root. Essential checks cover enrolment, deployment, networking,
// service and proxy isolation, settings, restart persistence and shutdown.
//
// Select additional groups with -check.
//
//   - upgrade tests paired boot files, feed verification and fallback.
//   - recovery tests rollback, pruning, interrupted uploads and crashes.
//   - claim tests console enrolment on a keyless image. On its own it skips
//     the essential checks.
//
// The standalone checks use separate inputs. Run make check-manager for a
// manager crash, make check-git for HTTPS Git or make check-previous for
// an upgrade from a tagged image.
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

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

const (
	appName  = "app"
	logDir   = "output/log"
	ghostLog = logDir + "/check-deploy.log"
	// NODE_LIST overrides the private image's default key list.
	defaultKeyList = "keys/operator.json"
	hostName       = "check"
	// QEMU isolates the second interface on its own network.
	privateNetwork = "10.99.0.0/24"
	privateAddress = "10.99.0.15"
	// The guest sees forwarded connections from this address.
	qemuHost = "10.0.2.2"
	// Failure bounds only. QEMU reports readiness as soon as the API is listening.
	bootTimeout  = 15 * time.Second
	crashTimeout = 20 * time.Second
	// GoHost gives the app 5s to stop and its log 2s to flush.
	stopTimeout = 10 * time.Second
	healthPath  = "/health"
	// healthTimeout is how long a release has to pass its health check.
	healthTimeout       = "3s"
	rejectHealthTimeout = "1s"
)

// The groups of checks that -check can name, beside the essential ones.
const (
	groupUpgrade  = "upgrade"
	groupRecovery = "recovery"
	groupClaim    = "claim"
	groupGit      = "git"
	groupPrevious = "previous"
	groupManager  = "manager"
)

var allGroups = []string{groupUpgrade, groupRecovery, groupClaim}

// An empty -check runs only essential checks.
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
		case slices.Contains(allGroups, name) || name == groupGit || name == groupPrevious || name == groupManager:
			groups[name] = true
		default:
			return nil, fmt.Errorf("no group of checks %q: choose from %s, %s, previous, manager, or all", name, strings.Join(allGroups, ", "), groupGit)
		}
	}
	for _, standalone := range []string{groupPrevious, groupManager} {
		if groups[standalone] && len(groups) != 1 {
			return nil, fmt.Errorf("the %s group runs alone", standalone)
		}
	}
	return groups, nil
}

func main() {
	check := flag.String("check", "", "groups of checks to run beside the essential ones, separated by commas: "+strings.Join(allGroups, ", ")+", git, previous, manager, or all")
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
	Kind         string            `json:"kind"`
	Services     map[string]string `json:"services"`
	Helpers      map[string]string `json:"helpers"`
	Releases     []string          `json:"releases"`
	Current      string            `json:"current"`
	Previous     string            `json:"previous"`
	StartupError string            `json:"startup_error"`
	Restarts     uint64            `json:"restarts"`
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
	// The app reports its executable hash, so index built releases by hash.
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
	// Enrolment persists on the disk copy across boots.
	enrolled bool
	// healthTimeout replaces the default health check timeout when set.
	healthTimeout string
	// nodeName is the name in the node's settings, when set.
	nodeName string
	// deployFrom is the node's deploy_from, when set.
	deployFrom []string
	signals    *appSignals
	// Extended checks use a local TLS feed when updates is set.
	feed     *feed
	feedPort int
	feedCA   string
	updates  bool

	service, helper deployFixture
	// Keep the previous service release for rollback.
	serviceRelease, serviceLabel, servicePrevious string

	// Track dependencies separately from the selected helper and its label.
	helpers                    []string
	helperRelease, helperLabel string

	// An empty volumeSource skips volume checks. Attach a copy as a SCSI disk
	// and retain the first app report to verify persistence.
	volumeSource, volumeImage string
	// The disk extends volumeGrowth bytes past the original filesystem.
	volumeSourceBytes  int64
	volume, volumeData string
	// groups are the groups of checks to run beside the essential ones.
	groups map[string]bool
	// Claim tests boot a keyless image and enrol using its console code.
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
		releases:     map[string]string{},
		ctx:          ctx,
		log:          work.Log,
		appDir:       filepath.Join(temp, "app"),
		secrets:      filepath.Join(temp, "secrets"),
		keyList:      keyList,
		ghost:        fixture.Ghost{Path: filepath.Join(temp, "ghost")},
		image:        filepath.Join(temp, "disk.img"),
		service:      deployFixture{dir: filepath.Join(temp, serviceName), kind: "service"},
		helper:       deployFixture{dir: filepath.Join(temp, helperName), kind: "helper"},
		volumeSource: volume,
		volumeImage:  filepath.Join(temp, "volume.img"),
		nonce:        strconv.FormatInt(time.Now().UnixNano(), 36),
		groups:       groups,
		unclaimed:    unclaimed,
	}
	c.step("Checking %s, built %s. The image itself is not changed.", image, info.ModTime().Format(time.DateTime))
	if err := c.prepare(image); err != nil {
		return err
	}
	if groups[groupRecovery] || groups[groupManager] {
		c.signals = newAppSignals()
		defer c.signals.server.Close()
		defer c.signals.server.CloseClientConnections()
	}
	return c.scenario()
}

func (c *checker) prepare(image string) error {
	if err := fixture.CopyFile(c.image, image); err != nil {
		return err
	}
	if c.volumeSource != "" {
		err := fixture.CopyFile(c.volumeImage, c.volumeSource)
		if err != nil {
			return fmt.Errorf("copy the volume (run make image first): %w", err)
		}
		// Simulate provider resizing to test filesystem growth at mount.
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
	// Leave room for first-boot partition growth.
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
	for _, f := range []deployFixture{c.service, c.helper} {
		err = c.prepareFixture(f)
		if err != nil {
			return err
		}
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

// The claim group can run alone without the essential checks.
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
	// After enrolment the node has settings but no release to serve.
	vm, err := c.boot(1, false)
	if err != nil {
		return err
	}
	defer vm.Kill()
	if c.groups[groupManager] {
		return c.checkManagerRestart(vm)
	}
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

	// Leave a measurable gap before the replacement listens on a helper update.
	second, err := c.deploy("-X main.startDelay=250ms", healthPath)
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
	// Reuse the running build to isolate the volume change.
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
		err = c.checkServiceReplacement()
		if err != nil {
			return err
		}
	}

	// Use the service checks above to cover the config expiry interval.
	err = c.expectReleaseRoot()
	if err != nil {
		return err
	}
	c.step("ok  app read its config at startup, the config was then removed, and its root has no /proc or GoHost files")
	if c.groups[groupRecovery] {
		current, err = c.checkRejectionAndRollback(vm, second, first)
		previous = second
		if err != nil {
			return err
		}
	}

	// The proxy reports how it runs on the console, so this costs no time.
	err = expectConfinedProxy(vm.Console)
	if err != nil {
		return err
	}
	c.step("ok  the manager and proxy have separate users and roots, both with no_new_privs")

	// Settings wait for reboot. Reject changes that lock out ghost.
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

// Without --force, enrolment must reject settings that exclude the caller.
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

// Only console output proves the knock worked when ghost is already allowed.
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

// Restrict the temporary app to the local image to prevent external deploys.
func (c *checker) configure(ldflags, health string) error {
	// The checks exceed normal single-address limits.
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
	// Vary the build number to give each release a unique hash.
	return writeMakefile(c.appDir, ".", fmt.Sprintf("-s -w -X main.build=%s-%d %s", c.nonce, c.build, ldflags))
}

func writeMakefile(dir, source, ldflags string) error {
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tcd '%s' && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='%s' -o '$(CURDIR)/bin/app' .\n", source, ldflags)
	return os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0644)
}

// run runs ghost in the temporary app and returns its standard output.
func (c *checker) run(args ...string) ([]byte, error) {
	return c.ghost.Run(c.ctx, c.log, c.appDir, args...)
}

// Return the release ID on successful build even if deployment fails.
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
	if strings.Contains(ldflags, "-X main.signal=") {
		file := filepath.Join(c.appDir, "signal.go")
		if err := fixture.CopyFile(file, "tests/check-deploy/testdata/signal.go"); err != nil {
			return "", err
		}
		defer os.Remove(file)
	}
	if err := c.configure(ldflags, health); err != nil {
		return "", err
	}
	// Build separately so a build failure cannot pass for a rejected release.
	manifest, err := c.buildIn(c.appDir)
	if err != nil {
		return "", err
	}
	c.releases[manifest.SHA256] = manifest.Release
	return manifest.Release, nil
}

type buildManifest struct {
	Release string `json:"release"`
	SHA256  string `json:"sha256"`
	Kind    string `json:"kind"`
}

func (c *checker) buildIn(dir string) (buildManifest, error) {
	var manifest buildManifest
	output, err := c.ghost.Run(c.ctx, c.log, dir, "build", "--json")
	if err != nil {
		return manifest, err
	}
	err = json.Unmarshal(output, &manifest)
	if err != nil {
		return manifest, fmt.Errorf("read build output for %s: %w", filepath.Base(dir), err)
	}
	return manifest, nil
}

// deployBuilt deploys the release that was built last.
func (c *checker) deployBuilt() error {
	_, err := c.run("deploy", "--host", hostName, "--no-build", "--allow-dirty")
	return err
}

func (c *checker) status() (status, error) {
	return c.statusIn(c.appDir)
}

func (c *checker) statusIn(dir string) (status, error) {
	var state status
	output, err := c.ghost.Run(c.ctx, c.log, dir, "status", "--host", hostName, "--json")
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(output, &state)
	return state, err
}

// Growth beyond the image's 31 MiB partition confirms first-boot resizing.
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
	state, err := c.status()
	if err != nil {
		return err
	}
	got := state.Releases
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("host keeps releases %q, want %q", got, want)
	}
	return nil
}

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

// A reply on the private address requires a configured second interface.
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

// Check that config disappears after startup and /proc and private files remain
// inaccessible.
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
		if err := c.pause(100 * time.Millisecond); err != nil {
			return err
		}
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

// Map the executable hash reported through QEMU to its release ID.
func (c *checker) appVersionOn(port int) (string, error) {
	home, err := c.appHomeOn(port)
	return c.releaseOf(home.AppVersion), err
}

// Fall back to the executable hash for builds outside this check.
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
