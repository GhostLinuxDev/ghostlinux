package app

import (
	"bytes"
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
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// ghost deploy
// Builds the app's signed release, unless choice.noBuild, and deploys it to
// each host in turn, waiting for it to start there.
func runDeploy(dir string, app config.App, options hosts.Options, choice deployOptions) error {
	names, err := app.Targets(options.Host)
	if err != nil {
		return err
	}
	if options.Timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	app, err = appbuild.WithHealth(app)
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
	if !choice.noBuild {
		if _, err := appbuild.Build(dir, app, false, options.Verbose); err != nil {
			return err
		}
	}
	files, manifest, err := readRelease(bin, app)
	if err != nil {
		return err
	}
	if manifest.VCSDirty && !choice.allowDirty {
		return fmt.Errorf("release was built with uncommitted changes in the app folder; commit them or use --allow-dirty")
	}

	var results []report.HostStatus
	var deployErr error
	// A release is tagged once, when every host named is running it. A deploy
	// only to nodes on this machine is a test, and is not tagged.
	live := !choice.dryRun && !app.Background() && manifest.VCSRevision != "" && !appbuild.OnThisMachine(app, names)
	for i, name := range names {
		status, err := deployTo(dir, app, name, files, manifest, options, choice)
		if status.Current != manifest.IDOn(status) || status.Activation.State == "pending_restart" {
			live = false
		}
		if status.App == app.Name {
			results = append(results, report.HostStatus{Host: name, Status: status})
			if !options.JSON {
				if status.Activation.State == "pending_restart" {
					fmt.Printf("%s: release %s staged. Restart GoHost to activate it.\n", name, report.ShortRelease(manifest.SHA256))
				}
				if err := report.Print(status, false); err != nil {
					return err
				}
			}
		}
		if err != nil {
			deployErr = fmt.Errorf("%s: %w", name, err)
			break
		}
		if !choice.dryRun && status.Activation.State == "pending_restart" && i+1 < len(names) {
			deployErr = fmt.Errorf("%s: restart and verify this host before deploying to the remaining hosts", name)
			break
		}
	}
	if options.JSON && len(results) != 0 {
		var output any = results
		if options.Host != "" {
			output = results[0].Status
		}
		if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
			return err
		}
	}
	if deployErr == nil && live {
		// With --json, standard output holds only the JSON.
		out := os.Stdout
		if options.JSON {
			out = os.Stderr
		}
		tag, created, err := appbuild.Tag(dir, manifest)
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

// releaseFiles are a signed release: the path of its executable, which is
// read as it is uploaded and never held in memory, and its manifest and
// signature.
type releaseFiles struct {
	binary              string
	manifest, signature []byte
}

// deployOptions are ghost deploy's own options.
type deployOptions struct {
	// noBuild deploys the signed release already built, in place of building
	// one.
	noBuild bool
	// allowDirty deploys a build of an app folder with uncommitted changes.
	allowDirty bool
	// dryRun checks the release and the hosts without uploading.
	dryRun bool
}

func deployTo(dir string, app config.App, host string, files releaseFiles, manifest appbuild.Manifest, options hosts.Options, choice deployOptions) (nodeclient.Status, error) {
	var status nodeclient.Status
	client, err := nodeclient.New(app, host, app.Hosts[host].Address, options.Verbose)
	if err != nil {
		return status, err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()
	status, err = client.Status(ctx)
	if err != nil {
		return status, err
	}
	err = nodeclient.ServesApp(host, status.App, app.Name)
	if err != nil {
		return status, err
	}
	// A renewal sends the node's settings, which only the app's folder has.
	if choice.dryRun || app.Background() {
		client.WarnBeforeExpiry(host)
	} else {
		status, err = nodecert.Renew(ctx, client, app, host, status, options.JSON)
		if err != nil {
			return status, err
		}
	}
	if !choice.dryRun {
		client.UpdateKeyList(ctx, app.Secrets, host, status, options.JSON)
	}
	if !options.JSON {
		fmt.Printf("%s current release: %s\n", host, report.ShortRelease(status.Current))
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
	if !choice.dryRun && !app.Background() {
		serviceConfig, configPending, err = appbuild.SendConfig(ctx, client, dir)
		if err != nil {
			return status, err
		}
	}
	// A node says when it takes the ID apprelease gives a release. An older
	// one takes the SHA-256 of its executable.
	release := manifest.IDOn(status)
	running := status.Current == release
	volume := app.Hosts[host].Volume
	volumeChanged := status.VolumeName() != volume
	if running && !configPending && !volumeChanged {
		if !options.JSON {
			if app.Kind == config.KindHelper {
				fmt.Printf("%s: release %s is already selected. Nothing to deploy.\n", host, report.ShortRelease(release))
			} else {
				fmt.Printf("%s: release %s is already running. Nothing to deploy.\n", host, report.ShortRelease(release))
			}
		}
		return status, nil
	}
	if choice.dryRun {
		return status, nil
	}
	if running && !options.JSON {
		if configPending {
			fmt.Printf("%s: config changed. Restarting release %s to apply it.\n", host, report.ShortRelease(release))
		} else {
			fmt.Printf("%s: volume changed to %s. Restarting release %s to use it.\n", host, report.OrNone(volume), report.ShortRelease(release))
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
		if !options.JSON {
			fmt.Printf("%s: uploaded release %s\n", host, report.ShortRelease(release))
		}
	}
	request, err := appbuild.Authorize(app, host, nonce, release, serviceConfig)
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
	if !options.JSON {
		if app.Kind == config.KindHelper {
			fmt.Printf("%s: selecting helper %s, which restarts an app that lists it\n", host, app.Name)
		} else if app.Kind == config.KindService {
			fmt.Printf("%s: waiting for service %s to stay up for %s\n", host, app.Name, app.Health.Timeout)
		} else {
			fmt.Printf("%s: waiting for %s to pass its health check at %s, for up to %s\n", host, app.Name, app.Health.Path, app.Health.Timeout)
		}
	}
	wait := time.NewTimer(2 * nodeclient.ActivationPoll)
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
					return status, fmt.Errorf("release %s is running, but not with the volume %s: upgrade the node", report.ShortRelease(release), report.OrNone(volume))
				}
				return status, nil
			case "pending_restart":
				return status, nil
			case "rolled_back":
				return status, fmt.Errorf("release %s rolled back: %s", report.ShortRelease(release), status.Activation.Error)
			}
		}
		select {
		case <-ctx.Done():
			return status, exit.Timeout(fmt.Errorf("waiting for activation of %s: %w", report.ShortRelease(release), ctx.Err()))
		case <-wait.C:
		}
		wait.Reset(nodeclient.ActivationPoll)
	}
}

func readRelease(bin string, app config.App) (releaseFiles, appbuild.Manifest, error) {
	files := releaseFiles{binary: filepath.Join(bin, "app")}
	var manifest appbuild.Manifest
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
func checkReleaseLimitOn(host string, manifest appbuild.Manifest, status nodeclient.Status) error {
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
