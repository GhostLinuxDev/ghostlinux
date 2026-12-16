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

	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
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

// releaseFiles are a signed release: the path of its executable, which is
// read as it is uploaded and never held in memory, and its manifest and
// signature.
type releaseFiles struct {
	binary              string
	manifest, signature []byte
}

// hostStatus is one host's status in the JSON of a command that acted on
// every host. A command given --host prints that host's status alone.
type hostStatus struct {
	Host string `json:"host"`
	nodeclient.Status
}

func deploy(dir string, app config.App, options deployOptions) error {
	names, err := app.Targets(options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	app, err = withHealth(app)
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
		if _, err := buildApp(dir, app, false, options.verbose); err != nil {
			return err
		}
	}
	files, manifest, err := readRelease(bin, app)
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
	live := !options.dryRun && !app.Background() && manifest.VCSRevision != "" && !onThisMachine(app, names)
	for i, name := range names {
		status, err := deployTo(dir, app, name, files, manifest, options)
		if status.Current != manifest.idOn(status) || status.Activation.State == "pending_restart" {
			live = false
		}
		if status.App == app.Name {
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
			output = results[0].Status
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

func deployTo(dir string, app config.App, host string, files releaseFiles, manifest releaseManifest, options deployOptions) (nodeclient.Status, error) {
	var status nodeclient.Status
	client, err := nodeclient.New(app, host, app.Hosts[host].Address, options.verbose)
	if err != nil {
		return status, err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	status, err = client.Status(ctx)
	if err != nil {
		return status, err
	}
	err = servesApp(host, status.App, app.Name)
	if err != nil {
		return status, err
	}
	// A renewal sends the node's settings, which only the app's folder has.
	if options.dryRun || app.Background() {
		client.WarnBeforeExpiry(host)
	} else {
		status, err = nodecert.Renew(ctx, client, app, host, status, options.asJSON)
		if err != nil {
			return status, err
		}
	}
	if !options.dryRun {
		updateKeyList(ctx, client, app.Secrets, host, status, options.asJSON)
	}
	if !options.asJSON {
		fmt.Printf("%s current release: %s\n", host, shortRelease(status.Current))
		if status.StartupError != "" {
			what := "app"
			if app.Background() {
				what = app.Kind + " " + app.Name
			}
			if app.Kind == config.KindHelper {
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
	if !options.dryRun && !app.Background() {
		serviceConfig, configPending, err = sendConfig(ctx, client, dir)
		if err != nil {
			return status, err
		}
	}
	// A node says when it takes the ID apprelease gives a release. An older
	// one takes the SHA-256 of its executable.
	release := manifest.idOn(status)
	running := status.Current == release
	volume := app.Hosts[host].Volume
	volumeChanged := status.VolumeName() != volume
	if running && !configPending && !volumeChanged {
		if !options.asJSON {
			if app.Kind == config.KindHelper {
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
	if err := client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &releases); err != nil {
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
		if err := upload(ctx, client, path, files); err != nil {
			return status, err
		}
		if !options.asJSON {
			fmt.Printf("%s: uploaded release %s\n", host, shortRelease(release))
		}
	}
	request, err := authorize(app, host, nonce, release, serviceConfig)
	if err != nil {
		return status, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return status, err
	}
	if err := client.Request(ctx, http.MethodPost, path+"/activate", "application/json", bytes.NewReader(payload), nil); err != nil {
		return status, err
	}
	if !options.asJSON {
		if app.Kind == config.KindHelper {
			fmt.Printf("%s: selecting helper %s, which restarts an app that lists it\n", host, app.Name)
		} else if app.Kind == config.KindService {
			fmt.Printf("%s: waiting for service %s to stay up for %s\n", host, app.Name, app.Health.Timeout)
		} else {
			fmt.Printf("%s: waiting for %s to pass its health check at %s, for up to %s\n", host, app.Name, app.Health.Path, app.Health.Timeout)
		}
	}
	wait := time.NewTimer(2 * activationPoll)
	defer wait.Stop()
	for {
		status, err = client.Status(ctx)
		if err != nil {
			return status, err
		}
		status.Nonce = ""
		if status.Activation.SHA256 == release {
			switch status.Activation.State {
			case "active":
				// A GoHost from before volumes were per host ignores one.
				if status.VolumeName() != volume {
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
func withHealth(app config.App) (config.App, error) {
	if app.Background() {
		app.Health.Timeout = cmp.Or(app.Health.Timeout, "10s")
		timeout, err := time.ParseDuration(app.Health.Timeout)
		if err != nil || timeout <= 0 || timeout > time.Minute {
			return app, exit.Usage(fmt.Errorf("a %s's health timeout in %s must be at most 60s", app.Kind, config.FileName))
		}
		return app, nil
	}
	if app.Health.Path == "" {
		app.Health.Path = "/health"
	}
	if app.Health.Timeout == "" {
		app.Health.Timeout = "15s"
	}
	timeout, err := time.ParseDuration(app.Health.Timeout)
	if err != nil || timeout <= 0 || !strings.HasPrefix(app.Health.Path, "/") {
		return app, exit.Usage(fmt.Errorf("invalid health path or timeout in %s", config.FileName))
	}
	return app, nil
}

func readRelease(bin string, app config.App) (releaseFiles, releaseManifest, error) {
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
	if manifest.Schema != 1 || manifest.App != app.Name || manifest.Kind != app.Kind || !slices.Equal(manifest.Helpers, app.Helpers) ||
		manifest.MaxRequestBytes != app.MaxRequestBytes || manifest.RequestTimeout != app.RequestTimeout ||
		manifest.MaxReleaseMB != app.MaxReleaseMB || manifest.Size != size ||
		manifest.SHA256 != sum || len(files.signature) != ed25519.SignatureSize {
		return files, manifest, fmt.Errorf("signed artifacts do not match the app and manifest; run ghost build")
	}
	return files, manifest, nil
}

// checkReleaseLimitOn refuses a release whose max_release_mb the host
// would not take: one larger than the host allows, or any to a GoHost from
// before releases could set it, which would take the release for another.
func checkReleaseLimitOn(host string, manifest releaseManifest, status nodeclient.Status) error {
	if manifest.MaxReleaseMB <= status.MaxReleaseMB {
		return nil
	}
	if status.MaxReleaseMB == 0 {
		return fmt.Errorf("%s runs a GoHost that does not take max_release_mb from %s; upgrade it first", host, config.FileName)
	}
	return fmt.Errorf("%s takes max_release_mb up to %d, less than %s asks for", host, status.MaxReleaseMB, config.FileName)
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
func upload(ctx context.Context, client *nodeclient.Client, path string, files releaseFiles) error {
	body, contentType, err := releaseBody(files)
	if err != nil {
		return fmt.Errorf("read signed artifact app: %w", err)
	}
	defer body.Close()
	return client.Request(ctx, http.MethodPut, path, contentType, body, nil)
}

// releaseBody returns the multipart body of a release upload and its
// content type. The signed manifest goes first, so a node can take the
// executable's limit from its max_release_mb before the executable arrives,
// and the executable is read from its file as the body is read.
func releaseBody(files releaseFiles) (*nodeclient.FileBody, string, error) {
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
	body, err := nodeclient.NewFileBody(files.binary, head, tail)
	if err != nil {
		return nil, "", err
	}
	return body, writer.FormDataContentType(), nil
}

func printDeployStatus(status nodeclient.Status, asJSON bool) error {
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
