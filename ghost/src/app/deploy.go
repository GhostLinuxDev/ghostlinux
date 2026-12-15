package app

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

type deployOptions struct {
	host       string
	noBuild    bool
	allowDirty bool
	dryRun     bool
	asJSON     bool
	verbose    bool
	timeout    time.Duration
}

type deployStatus struct {
	App string `json:"app"`
	// Kind is "service" in a background service's status and "helper" in a
	// helper's.
	Kind     string  `json:"kind,omitempty"`
	Current  string  `json:"current"`
	Previous string  `json:"previous"`
	Restarts *uint64 `json:"restarts,omitempty"`
	Selected string  `json:"selected,omitempty"`
	// StartupError explains why the host has no running release.
	StartupError string `json:"startup_error,omitempty"`
	Activation   struct {
		SHA256     string     `json:"sha256"`
		State      string     `json:"state"`
		Error      string     `json:"error,omitempty"`
		HealthPath string     `json:"health_path,omitempty"`
		StartedAt  *time.Time `json:"started_at,omitempty"`
		FinishedAt *time.Time `json:"finished_at,omitempty"`
	} `json:"activation"`
	Logs []string `json:"logs,omitempty"`
	// Services are the node's background services and their running
	// releases, in the app's status.
	Services map[string]string `json:"services,omitempty"`
	// Helpers are the node's helpers and their selected releases, in the
	// app's status.
	Helpers map[string]string `json:"helpers,omitempty"`
	// GoHost is the SHA-256 of the GoHost executable the node runs,
	// Initramfs of the boot file it started from, and Kernel of the kernel
	// it booted. A background service's status has none of them.
	GoHost    string `json:"gohost,omitempty"`
	Initramfs string `json:"initramfs,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	// KernelRelease is the release the running kernel gives, such as 7.3.7.
	KernelRelease string `json:"kernel_release,omitempty"`
	// Boot says how long the node's last boot took, stage by stage, and
	// UptimeMS how long its kernel has run. A service's status gives neither.
	Boot     bootTimes `json:"boot,omitzero"`
	UptimeMS int64     `json:"uptime_ms,omitempty"`
	// ReleaseIDs is "manifest" from a node that names a release by the ID
	// apprelease gives it, and empty from one that names it by the SHA-256 of
	// its executable.
	ReleaseIDs string `json:"release_ids,omitempty"`
	// MaxReleaseMB is the most a release may set max_release_mb to on
	// the node, in MiB. A GoHost from before releases could set it gives none.
	MaxReleaseMB int64 `json:"max_release_mb,omitempty"`
	// Nonce is the host's one-time value for a deploy intent.
	Nonce string `json:"nonce,omitempty"`
	// KeyLists is the version of each key list the node holds, by name. A
	// node given no roots holds none, and trusts its image's keys.
	KeyLists map[string]uint64 `json:"key_lists,omitempty"`
	// Trust is what the node trusts and which key it is. A GoHost from
	// before it was reported gives none.
	Trust *nodeTrust `json:"trust,omitempty"`
	// CertificateExpires is when the host's certificate expires. ghost status
	// adds it from the certificate the host presented.
	CertificateExpires *time.Time `json:"certificate_expires,omitempty"`
	// Disk is the space on the node's boot disk, in bytes. A GoHost from
	// before it was reported gives none.
	Disk *diskSpace `json:"disk,omitempty"`
	// Volume is the volume the running release keeps its data on, or nil
	// for none. A GoHost from before volumes were per host gives none.
	Volume *volumeSpace `json:"volume,omitempty"`
	// FailedHandshakes counts the TLS handshakes from clients that failed
	// on each of the node's ports since boot, by port: https or deploy.
	FailedHandshakes map[string]failedHandshakes `json:"failed_handshakes,omitempty"`
	// Releases are the IDs of the releases the host keeps, sorted. ghost
	// status adds them from the host's list of releases.
	Releases []string `json:"releases,omitempty"`
	// Updates is what the node's update client knows. A service's status
	// gives none.
	Updates *nodeUpdates `json:"updates,omitempty"`
}

// nodeTrust is the node's report of the roots of each list it holds, its own
// key, and the deploy key that signed its certificate.
type nodeTrust struct {
	Lists []struct {
		List    string   `json:"list"`
		Version uint64   `json:"version"`
		Roots   []string `json:"roots"`
		Scopes  []string `json:"scopes"`
	} `json:"lists,omitempty"`
	NodeKey           string `json:"node_key,omitempty"`
	NodeKeyKind       string `json:"node_key_kind,omitempty"`
	CertificateSigner string `json:"certificate_signer,omitempty"`
}

// nodeUpdates is the update client's part of a node's status.
type nodeUpdates struct {
	Channel string `json:"channel"`
	Window  string `json:"window"`
	Running string `json:"running,omitempty"`
	// Build is the local build the node runs, in place of a release.
	Build       string     `json:"build,omitempty"`
	Newest      string     `json:"newest,omitempty"`
	Staged      string     `json:"staged,omitempty"`
	Failed      string     `json:"failed,omitempty"`
	LastCheck   *time.Time `json:"last_check,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
}

// diskSpace is the space on a node's boot disk, in bytes, and what each part
// of it uses, largest first, where the node says.
type diskSpace struct {
	Size int64 `json:"size"`
	Free int64 `json:"free"`
	Used []struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	} `json:"used,omitempty"`
}

// volumeSpace is a volume a release keeps its data on: its name, and its
// size and free space in bytes once the node has mounted it.
type volumeSpace struct {
	Name string `json:"name"`
	Size int64  `json:"size,omitempty"`
	Free int64  `json:"free,omitempty"`
}

// volumeName is the name of the volume a status reports, or "".
func (status deployStatus) volumeName() string {
	if status.Volume == nil {
		return ""
	}
	return status.Volume.Name
}

// releaseFiles are a signed release: the path of its executable, which is
// read as it is uploaded and never held in memory, and its manifest and
// signature.
type releaseFiles struct {
	binary              string
	manifest, signature []byte
}

// resolveDeployHost returns the host named, which must be one in ghost.json.
func resolveDeployHost(config appConfig, host string) (string, deployHost, error) {
	target, ok := config.Hosts[host]
	if !ok || host == "" || !filepath.IsLocal(host) || filepath.Base(host) != host || host == "." {
		return "", deployHost{}, exit.Usage(fmt.Errorf("name a host in %s with --host", configName))
	}
	return host, target, nil
}

// targetHosts returns the hosts a command acts on, in name order: the one
// named, or with none named every host in ghost.json that is not marked
// manual. A command works through them in turn and stops at the first to fail.
func targetHosts(config appConfig, host string) ([]string, error) {
	names := []string{host}
	if host == "" {
		names = nil
		for name, target := range config.Hosts {
			if !target.Manual {
				names = append(names, name)
			}
		}
		sort.Strings(names)
	}
	if len(names) == 0 {
		return nil, exit.Usage(fmt.Errorf("no hosts to act on in %s; add one, or name a manual one with --host", configName))
	}
	for _, name := range names {
		_, _, err := resolveDeployHost(config, name)
		if err != nil {
			return nil, err
		}
	}
	return names, nil
}

// hostStatus is one host's status in the JSON of a command that acted on
// every host. A command given --host prints that host's status alone.
type hostStatus struct {
	Host string `json:"host"`
	deployStatus
}

func deploy(dir string, config appConfig, options deployOptions) error {
	names, err := targetHosts(config, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	config, err = withHealth(config)
	if err != nil {
		return err
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(bin, ".deploy.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("lock deploy: %w", err)
	}
	if !options.noBuild {
		if _, err := buildApp(dir, config, false, options.verbose); err != nil {
			return err
		}
	}
	files, manifest, err := readRelease(bin, config)
	if err != nil {
		return err
	}
	if manifest.VCSDirty && !options.allowDirty {
		return fmt.Errorf("release was built with uncommitted changes in the app folder; commit them or use --allow-dirty")
	}

	var results []hostStatus
	var deployErr error
	// A release is tagged once, when every host named is running it. A deploy
	// only to nodes on this machine is a test, and is not tagged.
	live := !options.dryRun && !config.background() && manifest.VCSRevision != "" && !onThisMachine(config, names)
	for i, name := range names {
		status, err := deployTo(dir, config, name, files, manifest, options)
		if status.Current != manifest.idOn(status) || status.Activation.State == "pending_restart" {
			live = false
		}
		if status.App == config.Name {
			results = append(results, hostStatus{name, status})
			if !options.asJSON {
				if status.Activation.State == "pending_restart" {
					fmt.Printf("%s: release %s staged. Restart GoHost to activate it.\n", name, shortRelease(manifest.SHA256))
				}
				if err := printDeployStatus(status, false); err != nil {
					return err
				}
			}
		}
		if err != nil {
			deployErr = fmt.Errorf("%s: %w", name, err)
			break
		}
		if !options.dryRun && status.Activation.State == "pending_restart" && i+1 < len(names) {
			deployErr = fmt.Errorf("%s: restart and verify this host before deploying to the remaining hosts", name)
			break
		}
	}
	if options.asJSON && len(results) != 0 {
		var output any = results
		if options.host != "" {
			output = results[0].deployStatus
		}
		if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
			return err
		}
	}
	if deployErr == nil && live {
		// With --json, standard output holds only the JSON.
		out := os.Stdout
		if options.asJSON {
			out = os.Stderr
		}
		tag, created, err := tagRelease(dir, manifest)
		switch {
		case err != nil:
			// The release is live, so a missing tag does not fail the deploy.
			fmt.Fprintf(os.Stderr, "Release not tagged: %v\n", err)
		case tag == "":
			// ghost's own repository tags no releases.
		case created:
			fmt.Fprintf(out, "Tagged %.12s as %s.\n", manifest.VCSRevision, tag)
		default:
			fmt.Fprintf(out, "Already tagged %s.\n", tag)
		}
	}
	return deployErr
}

func deployTo(dir string, config appConfig, host string, files releaseFiles, manifest releaseManifest, options deployOptions) (deployStatus, error) {
	var status deployStatus
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return status, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	status, err = client.status(ctx)
	if err != nil {
		return status, err
	}
	err = servesApp(host, status.App, config.Name)
	if err != nil {
		return status, err
	}
	// A renewal sends the node's settings, which only the app's folder has.
	if options.dryRun || config.background() {
		client.warnBeforeExpiry(host)
	} else {
		status, err = client.renew(ctx, dir, config, host, status, options.asJSON)
		if err != nil {
			return status, err
		}
	}
	if !options.dryRun {
		client.updateKeyList(ctx, dir, config, host, status, options.asJSON)
	}
	if !options.asJSON {
		fmt.Printf("%s current release: %s\n", host, shortRelease(status.Current))
		if status.StartupError != "" {
			what := "app"
			if config.background() {
				what = config.Kind + " " + config.Name
			}
			if config.Kind == kindHelper {
				fmt.Printf("%s has no usable %s: %s\n", host, what, terminal.Clean(status.StartupError))
			} else {
				fmt.Printf("%s has no running %s: %s\n", host, what, terminal.Clean(status.StartupError))
			}
		}
	}
	// The one-time value is for signing, not for output.
	nonce := status.Nonce
	status.Nonce = ""
	err = checkReleaseLimitOn(host, manifest, status)
	if err != nil {
		return status, err
	}
	configPending := false
	var serviceConfig []byte
	if !options.dryRun && !config.background() {
		serviceConfig, configPending, err = client.sendConfig(ctx, dir)
		if err != nil {
			return status, err
		}
	}
	// A node says when it takes the ID apprelease gives a release. An older
	// one takes the SHA-256 of its executable.
	release := manifest.idOn(status)
	running := status.Current == release
	volume := config.Hosts[host].Volume
	volumeChanged := status.volumeName() != volume
	if running && !configPending && !volumeChanged {
		if !options.asJSON {
			if config.Kind == kindHelper {
				fmt.Printf("%s: release %s is already selected. Nothing to deploy.\n", host, shortRelease(release))
			} else {
				fmt.Printf("%s: release %s is already running. Nothing to deploy.\n", host, shortRelease(release))
			}
		}
		return status, nil
	}
	if options.dryRun {
		return status, nil
	}
	if running && !options.asJSON {
		if configPending {
			fmt.Printf("%s: config changed. Restarting release %s to apply it.\n", host, shortRelease(release))
		} else {
			fmt.Printf("%s: volume changed to %s. Restarting release %s to use it.\n", host, orNone(volume), shortRelease(release))
		}
	}

	var releases struct {
		Releases []struct {
			SHA256 string `json:"sha256"`
		} `json:"releases"`
	}
	if err := client.request(ctx, http.MethodGet, "/v1/releases", "", nil, &releases); err != nil {
		return status, err
	}
	hasRelease := false
	for _, kept := range releases.Releases {
		if kept.SHA256 == release {
			hasRelease = true
			break
		}
	}
	path := "/v1/releases/" + release
	if !hasRelease {
		if err := client.upload(ctx, path, files); err != nil {
			return status, err
		}
		if !options.asJSON {
			fmt.Printf("%s: uploaded release %s\n", host, shortRelease(release))
		}
	}
	request, err := authorize(dir, config, host, nonce, release, serviceConfig)
	if err != nil {
		return status, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return status, err
	}
	if err := client.request(ctx, http.MethodPost, path+"/activate", "application/json", bytes.NewReader(payload), nil); err != nil {
		return status, err
	}
	if !options.asJSON {
		if config.Kind == kindHelper {
			fmt.Printf("%s: selecting helper %s, which restarts an app that lists it\n", host, config.Name)
		} else if config.Kind == kindService {
			fmt.Printf("%s: waiting for service %s to stay up for %s\n", host, config.Name, config.Health.Timeout)
		} else {
			fmt.Printf("%s: waiting for %s to pass its health check at %s, for up to %s\n", host, config.Name, config.Health.Path, config.Health.Timeout)
		}
	}
	wait := time.NewTimer(2 * activationPoll)
	defer wait.Stop()
	for {
		status, err = client.status(ctx)
		if err != nil {
			return status, err
		}
		status.Nonce = ""
		if status.Activation.SHA256 == release {
			switch status.Activation.State {
			case "active":
				// A GoHost from before volumes were per host ignores one.
				if status.volumeName() != volume {
					return status, fmt.Errorf("release %s is running, but not with the volume %s: upgrade the node", shortRelease(release), orNone(volume))
				}
				return status, nil
			case "pending_restart":
				return status, nil
			case "rolled_back":
				return status, fmt.Errorf("release %s rolled back: %s", shortRelease(release), status.Activation.Error)
			}
		}
		select {
		case <-ctx.Done():
			return status, exit.Timeout(fmt.Errorf("waiting for activation of %s: %w", shortRelease(release), ctx.Err()))
		case <-wait.C:
		}
		wait.Reset(activationPoll)
	}
}

// activationPoll is how often ghost asks a node whether the release it
// activated is running. It asks once straight away, for a release that
// needs no start or fails at once, and then leaves the app twice this long
// before it asks again, since a start takes two or three seconds. The node
// limits how often a key may ask.
var activationPoll = time.Second

// withHealth fills in the default health check and checks it. A background
// service has no path, and its timeout is how long it must stay up after it
// starts, 10s unless ghost.json says otherwise, up to a minute. A helper's
// intent has the same form, though it never runs.
func withHealth(config appConfig) (appConfig, error) {
	if config.background() {
		config.Health.Timeout = cmp.Or(config.Health.Timeout, "10s")
		timeout, err := time.ParseDuration(config.Health.Timeout)
		if err != nil || timeout <= 0 || timeout > time.Minute {
			return config, exit.Usage(fmt.Errorf("a %s's health timeout in %s must be at most 60s", config.Kind, configName))
		}
		return config, nil
	}
	if config.Health.Path == "" {
		config.Health.Path = "/health"
	}
	if config.Health.Timeout == "" {
		config.Health.Timeout = "15s"
	}
	timeout, err := time.ParseDuration(config.Health.Timeout)
	if err != nil || timeout <= 0 || !strings.HasPrefix(config.Health.Path, "/") {
		return config, exit.Usage(fmt.Errorf("invalid health path or timeout in %s", configName))
	}
	return config, nil
}

func readRelease(bin string, config appConfig) (releaseFiles, releaseManifest, error) {
	files := releaseFiles{binary: filepath.Join(bin, "app")}
	var manifest releaseManifest
	for _, file := range []struct {
		name string
		data *[]byte
	}{{"manifest.json", &files.manifest}, {"manifest.sig", &files.signature}} {
		data, err := os.ReadFile(filepath.Join(bin, file.name))
		if err != nil {
			return files, manifest, fmt.Errorf("read signed artifact %s: %w", file.name, err)
		}
		*file.data = data
	}
	if err := json.Unmarshal(files.manifest, &manifest); err != nil {
		return files, manifest, fmt.Errorf("decode release manifest: %w", err)
	}
	size, sum, err := hashFile(files.binary)
	if err != nil {
		return files, manifest, fmt.Errorf("read signed artifact app: %w", err)
	}
	if manifest.Schema != 1 || manifest.App != config.Name || manifest.Kind != config.Kind || !slices.Equal(manifest.Helpers, config.Helpers) ||
		manifest.MaxRequestBytes != config.MaxRequestBytes || manifest.RequestTimeout != config.RequestTimeout ||
		manifest.MaxReleaseMB != config.MaxReleaseMB || manifest.Size != size ||
		manifest.SHA256 != sum || len(files.signature) != ed25519.SignatureSize {
		return files, manifest, fmt.Errorf("signed artifacts do not match the app and manifest; run ghost build")
	}
	return files, manifest, nil
}

// checkReleaseLimitOn refuses a release whose max_release_mb the host
// would not take: one larger than the host allows, or any to a GoHost from
// before releases could set it, which would take the release for another.
func checkReleaseLimitOn(host string, manifest releaseManifest, status deployStatus) error {
	if manifest.MaxReleaseMB <= status.MaxReleaseMB {
		return nil
	}
	if status.MaxReleaseMB == 0 {
		return fmt.Errorf("%s runs a GoHost that does not take max_release_mb from %s; upgrade it first", host, configName)
	}
	return fmt.Errorf("%s takes max_release_mb up to %d, less than %s asks for", host, status.MaxReleaseMB, configName)
}

// hashFile returns the size of the file at path and its SHA-256, as hex.
func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	if err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(hash.Sum(nil)), nil
}

// upload sends a release to path, reading its executable from disk as it
// goes. The node checks the executable against the signed manifest, so one
// changed since readRelease is refused there.
func (client *deployClient) upload(ctx context.Context, path string, files releaseFiles) error {
	body, contentType, err := releaseBody(files)
	if err != nil {
		return fmt.Errorf("read signed artifact app: %w", err)
	}
	defer body.Close()
	return client.request(ctx, http.MethodPut, path, contentType, body, nil)
}

// releaseBody returns the multipart body of a release upload and its
// content type. The signed manifest goes first, so a node can take the
// executable's limit from its max_release_mb before the executable arrives,
// and the executable is read from its file as the body is read.
func releaseBody(files releaseFiles) (*fileBody, string, error) {
	var framing bytes.Buffer
	writer := multipart.NewWriter(&framing)
	for _, file := range []struct {
		field, name string
		data        []byte
	}{{"manifest", "manifest.json", files.manifest}, {"signature", "manifest.sig", files.signature}} {
		part, err := writer.CreateFormFile(file.field, file.name)
		if err != nil {
			return nil, "", err
		}
		_, err = part.Write(file.data)
		if err != nil {
			return nil, "", err
		}
	}
	_, err := writer.CreateFormFile("app", "app")
	if err != nil {
		return nil, "", err
	}
	head := bytes.Clone(framing.Bytes())
	framing.Reset()
	err = writer.Close()
	if err != nil {
		return nil, "", err
	}
	tail := bytes.Clone(framing.Bytes())
	info, err := os.Stat(files.binary)
	if err != nil {
		return nil, "", err
	}
	body := &fileBody{path: files.binary, head: head, tail: tail, length: int64(len(head)) + info.Size() + int64(len(tail))}
	err = body.open()
	if err != nil {
		return nil, "", err
	}
	return body, writer.FormDataContentType(), nil
}

// fileBody is a request body that is a file between a head and a tail,
// read from the file as it is sent. It has a known length and can be read
// again from the start, so a request whose connection fails before it is
// sent can be retried.
type fileBody struct {
	path       string
	head, tail []byte
	length     int64
	file       *os.File
	reader     io.Reader
}

func (b *fileBody) open() error {
	file, err := os.Open(b.path)
	if err != nil {
		return err
	}
	b.file = file
	b.reader = io.MultiReader(bytes.NewReader(b.head), file, bytes.NewReader(b.tail))
	return nil
}

func (b *fileBody) Read(p []byte) (int, error) { return b.reader.Read(p) }

func (b *fileBody) Close() error { return b.file.Close() }

// again returns a copy of the body to read from the start.
func (b *fileBody) again() (io.ReadCloser, error) {
	fresh := &fileBody{path: b.path, head: b.head, tail: b.tail, length: b.length}
	err := fresh.open()
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

func printDeployStatus(status deployStatus, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(status)
	}
	fmt.Printf("Current: %s; previous: %s\n", shortRelease(status.Current), shortRelease(status.Previous))
	printLogs(os.Stdout, status.Logs, resultLogLines)
	return nil
}

// orNone names a release that a status leaves empty.
func orNone(release string) string {
	if release == "" {
		return "none"
	}
	return release
}

// resultLogLines is how many log lines deploy, rollback and status show.
const resultLogLines = 20

// printLogs writes the last limit lines, or all of them when limit is zero.
// App output is untrusted, so control characters are removed.
func printLogs(w io.Writer, lines []string, limit int) {
	if len(lines) == 0 {
		return
	}
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	fmt.Fprintln(w, "Recent logs:")
	for _, line := range lines {
		fmt.Fprintf(w, "  %s\n", terminal.Clean(line))
	}
}
