package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
)

// The git group deploys the git helper and ghostgit, from apps/ghostgit, to
// a node with a volume, and clones and pushes through the node's HTTPS port
// with this machine's git.
const (
	// gitHelperBinary is the helper ghost build makes in apps/ghostgit/git.
	// The check deploys it as it is: building git needs Docker.
	gitHelperBinary = "apps/ghostgit/git/bin/app"
	gitAppSource    = "apps/ghostgit"
	// largePush is larger than the 100 MiB a node's proxy allows an app
	// that sets no max_request_bytes.
	largePush = 110 << 20
)

// checkGit runs the git group on a node of its own.
func (c *checker) checkGit() error {
	helper, err := filepath.Abs(gitHelperBinary)
	if err != nil {
		return err
	}
	_, err = os.Stat(helper)
	if err != nil {
		return fmt.Errorf("no git helper at %s: run ghost build in apps/ghostgit/git first", gitHelperBinary)
	}
	if c.volumeSource == "" {
		return errors.New("the git group needs a -volume image large enough for its pushes")
	}
	_, err = exec.LookPath("git")
	if err != nil {
		return errors.New("the git group needs git on this machine, to clone and push with")
	}
	vm, err := c.boot(1, false)
	if err != nil {
		return err
	}
	defer func() { vm.kill() }()

	helperDir := filepath.Join(filepath.Dir(c.appDir), "git")
	err = c.writeGitHelper(helperDir, helper)
	if err != nil {
		return err
	}
	_, err = c.runIn(helperDir, "deploy", "--host", hostName, "--allow-dirty")
	if err != nil {
		return fmt.Errorf("deploy the git helper: %w", err)
	}
	c.step("ok  git helper deployed")

	admin, reader, err := c.writeGitApp()
	if err != nil {
		return err
	}
	_, err = c.run("deploy", "--host", hostName, "--allow-dirty")
	if err != nil {
		return fmt.Errorf("deploy ghostgit: %w", err)
	}
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Activation.State != "active" || state.Volume == nil || state.Volume.Name != volumeName {
		return fmt.Errorf("ghostgit: activation %+v, volume %+v; want active on %s", state.Activation, state.Volume, volumeName)
	}
	c.step("ok  ghostgit deployed, ran the helper and passed its health check on the volume")

	err = c.gitRequest(http.MethodPost, "/admin/repos", admin, `{"name":"check/demo"}`, http.StatusCreated)
	if err != nil {
		return err
	}
	err = c.gitRequest(http.MethodPost, "/admin/repos", reader, `{"name":"check/other"}`, http.StatusForbidden)
	if err != nil {
		return err
	}
	c.step("ok  an admin token created a repository and a reading token could not")
	return c.cloneAndPush(admin, reader)
}

// writeGitHelper makes the helper's folder: ghost.json, and a Makefile that
// copies in the helper already built.
func (c *checker) writeGitHelper(dir, binary string) error {
	err := os.MkdirAll(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		return err
	}
	makefile := fmt.Sprintf("ghost-build:\n\tmkdir -p bin\n\tcp '%s' bin/app\n", binary)
	err = os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0644)
	if err != nil {
		return err
	}
	node := map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort))}
	data, err := json.MarshalIndent(map[string]any{
		"schema": 1, "name": "git", "kind": "helper",
		"hosts": map[string]any{hostName: node}, "secrets": c.secrets,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "secrets", "ghost.json"), data, 0600)
}

// writeGitApp makes ghostgit's folder: ghost.json, which lists the helper and
// names the volume, app.env with two tokens, and a Makefile that builds
// ghostgit. It returns the tokens.
func (c *checker) writeGitApp() (admin, reader string, err error) {
	err = os.MkdirAll(filepath.Join(c.appDir, "secrets"), 0700)
	if err != nil {
		return "", "", err
	}
	source, err := filepath.Abs(gitAppSource)
	if err != nil {
		return "", "", err
	}
	err = writeMakefile(c.appDir, source, "-s -w")
	if err != nil {
		return "", "", err
	}
	node := map[string]any{
		"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort)), "debug": true, "relax_limits": true,
		"volume": volumeName,
	}
	data, err := json.MarshalIndent(map[string]any{
		"schema": 1, "name": appName, "helpers": []string{"git"},
		"max_request_bytes": 1 << 30, "request_timeout": "30m",
		"hosts": map[string]any{hostName: node}, "secrets": c.secrets,
		// The app runs git version at start, which is slow under emulation.
		"health": map[string]string{"path": healthPath, "timeout": "15s"},
	}, "", "  ")
	if err != nil {
		return "", "", err
	}
	err = os.WriteFile(filepath.Join(c.appDir, "secrets", "ghost.json"), data, 0600)
	if err != nil {
		return "", "", err
	}
	admin, adminLine, err := tokens.New("check", "push=*:admin")
	if err != nil {
		return "", "", err
	}
	reader, readerLine, err := tokens.New("reader", "read=check/demo")
	if err != nil {
		return "", "", err
	}
	env := adminLine + "\n" + readerLine + "\n"
	return admin, reader, os.WriteFile(filepath.Join(c.appDir, "secrets", "app.env"), []byte(env), 0600)
}

// runIn runs ghost in dir.
func (c *checker) runIn(dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(c.ctx, c.ghost, args...)
	cmd.Dir = dir
	cmd.Stdout = io.MultiWriter(&stdout, c.log)
	cmd.Stderr = io.MultiWriter(&stderr, c.log)
	fmt.Fprintf(c.log, "$ (%s) ghost %s\n", filepath.Base(dir), strings.Join(args, " "))
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s in %s: %w: %s", args[0], filepath.Base(dir), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// gitRequest sends a request to ghostgit through the node's HTTPS port,
// signed in with secret, and checks its status.
func (c *checker) gitRequest(method, path, secret, body string, want int) error {
	public, err := c.deployPublic()
	if err != nil {
		return err
	}
	config, err := deploykey.NodeClient([]ed25519.PublicKey{public}, "127.0.0.1")
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 30 * time.Second, Transport: transport}
	request, err := http.NewRequestWithContext(c.ctx, method, fmt.Sprintf("https://127.0.0.1:%d%s", c.httpsPort, path), strings.NewReader(body))
	if err != nil {
		return err
	}
	request.SetBasicAuth("git", secret)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode != want {
		return fmt.Errorf("%s %s: HTTP %d, want %d: %s", method, path, response.StatusCode, want, bytes.TrimSpace(text))
	}
	return nil
}

// cloneAndPush pushes to the repository, clones it, pushes a commit larger
// than a node's default request limit, and clones that, with this machine's
// git through the node's HTTPS port.
func (c *checker) cloneAndPush(admin, reader string) error {
	temp, err := os.MkdirTemp(filepath.Dir(c.appDir), "git-client-")
	if err != nil {
		return err
	}
	remote := func(secret string) string {
		u := &url.URL{Scheme: "https", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(c.httpsPort)), Path: "/check/demo.git"}
		if secret != "" {
			u.User = url.UserPassword("git", secret)
		}
		return u.String()
	}
	// The node's certificate is signed by the deploy key, which git does not
	// know, so git does not check it. Every object a clone brings is checked.
	git := func(dir string, args ...string) (string, error) {
		args = append([]string{"-c", "http.sslVerify=false", "-c", "transfer.fsckObjects=true"}, args...)
		cmd := exec.CommandContext(c.ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"HOME=" + temp, "PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Check", "GIT_AUTHOR_EMAIL=check@example.com",
			"GIT_COMMITTER_NAME=Check", "GIT_COMMITTER_EMAIL=check@example.com",
		}
		var output bytes.Buffer
		cmd.Stdout = io.MultiWriter(&output, c.log)
		cmd.Stderr = io.MultiWriter(&output, c.log)
		fmt.Fprintf(c.log, "$ git %s\n", strings.Join(args[4:], " "))
		err := cmd.Run()
		return output.String(), err
	}
	must := func(dir string, args ...string) error {
		output, err := git(dir, args...)
		if err != nil {
			return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(output))
		}
		return nil
	}

	work := filepath.Join(temp, "work")
	err = os.MkdirAll(work, 0755)
	if err != nil {
		return err
	}
	// ghostgit makes repositories with SHA-256 unless asked for SHA-1.
	err = must(work, "init", "--quiet", "--initial-branch=main", "--object-format=sha256")
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(work, "README"), []byte("hello from check-deploy\n"), 0644)
	if err != nil {
		return err
	}
	err = errors.Join(must(work, "add", "."), must(work, "commit", "--quiet", "-m", "first"))
	if err != nil {
		return err
	}
	_, err = git(work, "push", "--quiet", remote(""), "main")
	if err == nil {
		return errors.New("a push with no token was accepted")
	}
	_, err = git(work, "push", "--quiet", remote(reader), "main")
	if err == nil {
		return errors.New("a push with a token that may only read was accepted")
	}
	err = must(work, "push", "--quiet", remote(admin), "main")
	if err != nil {
		return err
	}
	clone := filepath.Join(temp, "clone")
	err = must(temp, "clone", "--quiet", remote(reader), clone)
	if err != nil {
		return err
	}
	got, err := os.ReadFile(filepath.Join(clone, "README"))
	if err != nil || string(got) != "hello from check-deploy\n" {
		return fmt.Errorf("the clone's README holds %q: %v", got, err)
	}
	c.step("ok  pushed with an admin token, cloned with a reading token, and refused pushes with none and with the reading token")

	// Random data, so the pack can't be compressed below the limit.
	large := make([]byte, largePush)
	_, err = rand.Read(large)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(large)
	err = os.WriteFile(filepath.Join(work, "large.bin"), large, 0644)
	if err != nil {
		return err
	}
	err = errors.Join(must(work, "add", "large.bin"), must(work, "commit", "--quiet", "-m", "large"))
	if err != nil {
		return err
	}
	start := time.Now()
	err = must(work, "push", "--quiet", remote(admin), "main")
	if err != nil {
		return fmt.Errorf("the push of %d MiB: %w", largePush>>20, err)
	}
	pushed := time.Since(start).Round(time.Second)
	start = time.Now()
	again := filepath.Join(temp, "again")
	err = must(temp, "clone", "--quiet", remote(admin), again)
	if err != nil {
		return fmt.Errorf("the clone of %d MiB: %w", largePush>>20, err)
	}
	cloned := time.Since(start).Round(time.Second)
	got, err = os.ReadFile(filepath.Join(again, "large.bin"))
	if err != nil || sha256.Sum256(got) != sum {
		return fmt.Errorf("the clone's large.bin differs from what was pushed: %v", err)
	}
	c.step("ok  pushed %d MiB in %s, past the proxy's default limit, and cloned it back intact in %s", largePush>>20, pushed, cloned)
	return nil
}
