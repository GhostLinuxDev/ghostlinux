package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// serviceName is the background service the check deploys beside the app.
const serviceName = "sleeper"

// serviceSettle is how long a service release must stay up to be kept. The
// sleeper starts at once.
const serviceSettle = "1s"

// serviceUID is the user GoHost gives the first service it starts after a
// boot, which here is the only one.
const serviceUID = 20000

// servicePort is the one TCP port the sleeper may connect to: the deploy
// API's, which listens on every node.
const servicePort = 44678

// sleeperSource is the background service: it reports how it was started,
// then runs until it is stopped, or exits after exitAfter. A service runs as
// a user of its own with an empty environment, and sees the host's /proc,
// where PID 1 is GoHost. It also reports what it can do to the app, which
// runs as another user: "app=denied" when it can neither read the app's
// environment or files nor signal it. And it reports the TCP connections it
// can make: "tcp=limited" when it reaches the deploy API's port, which its
// ghost.json allows, and is refused permission for port 443.
const sleeperSource = `package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var build, exitAfter string

// appAccess tries what one process may do to another only as the same user,
// on every process that runs a release as another user. It returns "denied"
// when all of it was refused, "none" when it found no such process, and
// otherwise what worked.
func appAccess() string {
	entries, _ := os.ReadDir("/proc")
	found, allowed := 0, []string{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		dir := "/proc/" + entry.Name()
		// A release runs as /app/app. Before that its process is still root.
		command, _ := os.ReadFile(dir + "/cmdline")
		info, err := os.Stat(dir)
		if err != nil || strings.TrimRight(string(command), "\x00") != "/app/app" {
			continue
		}
		owner, _ := info.Sys().(*syscall.Stat_t)
		if owner == nil || owner.Uid == 0 || int(owner.Uid) == os.Getuid() {
			continue
		}
		found++
		_, err = os.ReadFile(dir + "/environ")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("environ(%v)", err))
		}
		_, err = os.ReadDir(dir + "/root")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("root(%v)", err))
		}
		_, err = os.Open(dir + "/mem")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("mem(%v)", err))
		}
		err = syscall.Kill(pid, 0)
		if err != syscall.EPERM {
			allowed = append(allowed, fmt.Sprintf("signal(%v)", err))
		}
	}
	switch {
	case len(allowed) != 0:
		return strings.Join(allowed, "+")
	case found == 0:
		return "none"
	}
	return "denied"
}

// tcpAccess connects to the deploy API's port and to the frontend's. Both
// listen, so only a limit on outbound ports refuses the second. At boot a
// service starts before the deploy API listens, so a refused connection is
// tried again for a moment.
func tcpAccess() string {
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:44678", time.Second)
	for range 100 {
		if !errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		time.Sleep(20 * time.Millisecond)
		conn, err = net.DialTimeout("tcp4", "127.0.0.1:44678", time.Second)
	}
	if err != nil {
		return fmt.Sprintf("allowed(%v)", err)
	}
	conn.Close()
	conn, err = net.DialTimeout("tcp4", "127.0.0.1:443", time.Second)
	if err == nil {
		conn.Close()
		return "open"
	}
	if !errors.Is(err, fs.ErrPermission) {
		return fmt.Sprintf("other(%v)", err)
	}
	return "limited"
}

func main() {
	comm, err := os.ReadFile("/proc/1/comm")
	proc := strings.TrimSpace(string(comm))
	if err != nil {
		proc = err.Error()
	}
	// At boot the app may still be starting, so look for it for a moment.
	access := appAccess()
	for range 25 {
		if access != "none" {
			break
		}
		time.Sleep(20 * time.Millisecond)
		access = appAccess()
	}
	fmt.Printf("sleeper %s uid=%d env=%d pid1=%s app=%s tcp=%s\n", build, os.Getuid(), len(os.Environ()), proc, access, tcpAccess())
	if exitAfter != "" {
		delay, _ := time.ParseDuration(exitAfter)
		time.Sleep(delay)
		os.Exit(1)
	}
	// An empty select would end the program: Go reports a deadlock when no
	// goroutine can run.
	for {
		time.Sleep(time.Hour)
	}
}
`

// prepareService writes the service's source and its folder, which holds
// ghost.json and the executable ghost signs.
func (c *checker) prepareService() error {
	err := os.MkdirAll(c.serviceSource, 0755)
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(c.serviceSource, "main.go"), []byte(sleeperSource), 0644)
	if err != nil {
		return err
	}
	err = os.MkdirAll(filepath.Join(c.serviceDir, "secrets"), 0700)
	if err != nil {
		return err
	}
	node := map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort))}
	data, err := json.MarshalIndent(map[string]any{
		"schema": 1, "name": serviceName, "kind": "service", "binary": "bin/app",
		"hosts": map[string]any{hostName: node}, "default_host": hostName, "secrets": c.secrets,
		// How long a release must stay up to be kept.
		"health": map[string]string{"timeout": serviceSettle},
		// The deploy API's port, which the sleeper connects to. It tries
		// port 443 as well, which it must be refused.
		"outbound_ports": []int{servicePort},
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.serviceDir, "secrets", "ghost.json"), data, 0600)
}

// serviceStatus is a background service's status, and the app's list of
// services.
type serviceStatus struct {
	status
	Services map[string]string `json:"services"`
}

// runService runs ghost in the service's folder.
func (c *checker) runService(args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(c.ctx, c.ghost, args...)
	cmd.Dir = c.serviceDir
	cmd.Stdout = io.MultiWriter(&stdout, c.log)
	cmd.Stderr = io.MultiWriter(&stderr, c.log)
	fmt.Fprintf(c.log, "$ (%s) ghost %s\n", serviceName, strings.Join(args, " "))
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s for the service: %w: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// buildService compiles the sleeper and signs it with ghost, as a service
// built by other means, and returns the release and its build label.
func (c *checker) buildService(exitAfter string) (string, string, error) {
	c.build++
	label := fmt.Sprintf("%s-s%d", c.nonce, c.build)
	ldflags := "-s -w -X main.build=" + label
	if exitAfter != "" {
		ldflags += " -X main.exitAfter=" + exitAfter
	}
	build := exec.CommandContext(c.ctx, "go", "build", "-trimpath", "-ldflags", ldflags,
		"-o", filepath.Join(c.serviceDir, "bin", "app"), ".")
	build.Dir = c.serviceSource
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	build.Stdout, build.Stderr = c.log, c.log
	err := build.Run()
	if err != nil {
		return "", "", fmt.Errorf("build the service: %w", err)
	}
	output, err := c.runService("build", "--json")
	if err != nil {
		return "", "", err
	}
	var manifest struct {
		SHA256 string `json:"sha256"`
		Kind   string `json:"kind"`
	}
	err = json.Unmarshal(output, &manifest)
	if err != nil {
		return "", "", fmt.Errorf("read the service's build output: %w", err)
	}
	if manifest.Kind != "service" {
		return "", "", fmt.Errorf("the service's manifest has kind %q", manifest.Kind)
	}
	return manifest.SHA256, label, nil
}

// deployService builds and deploys the sleeper. A deploy waits for it to stay
// up for serviceSettle.
func (c *checker) deployService(exitAfter string) (string, string, error) {
	id, label, err := c.buildService(exitAfter)
	if err != nil {
		return "", "", err
	}
	_, err = c.runService("deploy", "--host", hostName, "--no-build")
	return id, label, err
}

func (c *checker) serviceStatus() (serviceStatus, error) {
	var state serviceStatus
	output, err := c.runService("status", "--host", hostName, "--json")
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(output, &state)
}

// expectService checks the service's releases and state, that it runs as a
// service should, and that the app's status lists it.
func (c *checker) expectService(current, previous, activation, label string) error {
	state, err := c.serviceStatus()
	if err != nil {
		return err
	}
	if state.Current != current || state.Previous != previous || state.Activation.State != activation {
		return fmt.Errorf("service current %q, previous %q, state %q; want %q, %q, %q",
			state.Current, state.Previous, state.Activation.State, current, previous, activation)
	}
	want := fmt.Sprintf("sleeper %s uid=%d env=0 pid1=init app=denied tcp=limited", label, serviceUID)
	if !slicesContain(state.Logs, want) {
		return fmt.Errorf("the service's lines do not include %q: %q", want, state.Logs)
	}
	output, err := c.run("status", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	var node serviceStatus
	err = json.Unmarshal(output, &node)
	if err != nil {
		return err
	}
	if node.Services[serviceName] != current {
		return fmt.Errorf("the app's status lists services %v, want %s running %q", node.Services, serviceName, current)
	}
	return nil
}

// slicesContain reports whether a line contains want.
func slicesContain(lines []string, want string) bool {
	for _, line := range lines {
		if strings.Contains(line, want) {
			return true
		}
	}
	return false
}

// checkService deploys a background service and leaves it running.
func (c *checker) checkService() error {
	first, firstLabel, err := c.deployService("")
	if err != nil {
		return err
	}
	err = c.expectService(first, "", "active", firstLabel)
	if err != nil {
		return fmt.Errorf("first service deploy: %w", err)
	}
	c.serviceLabel, c.serviceRelease, c.servicePrevious = firstLabel, first, ""
	c.step("ok  background service deployed, as a user of its own that cannot read or signal the app, with no environment, the host's /proc and only the outbound port it was given")
	return nil
}

// checkServiceRollback has a service release that exits early rejected,
// deploys another and rolls back. It leaves the service checkService
// deployed running.
func (c *checker) checkServiceRollback() error {
	first, firstLabel := c.serviceRelease, c.serviceLabel
	exiting, _, err := c.deployService("0s")
	if err == nil {
		return errors.New("a service release that exits at once was accepted")
	}
	state, err := c.serviceStatus()
	if err != nil {
		return err
	}
	if state.Activation.SHA256 != exiting || !strings.Contains(state.Activation.Error, "exited") {
		return fmt.Errorf("rejected service release reported %+v", state.Activation)
	}
	err = c.expectService(first, "", "rolled_back", firstLabel)
	if err != nil {
		return fmt.Errorf("rejected service release: %w", err)
	}
	c.step("ok  service release that exited early was rejected and the running one restarted")

	second, secondLabel, err := c.deployService("")
	if err != nil {
		return err
	}
	err = c.expectService(second, first, "active", secondLabel)
	if err != nil {
		return fmt.Errorf("second service deploy: %w", err)
	}
	_, err = c.runService("rollback", "--host", hostName)
	if err != nil {
		return err
	}
	err = c.expectService(first, second, "active", firstLabel)
	if err != nil {
		return fmt.Errorf("service rollback: %w", err)
	}
	c.serviceLabel, c.serviceRelease, c.servicePrevious = firstLabel, first, second
	c.step("ok  service deployed again and rolled back")
	return nil
}

// checkServiceAfterRestart checks the service started again at boot, then
// removes it.
func (c *checker) checkServiceAfterRestart() error {
	err := c.expectService(c.serviceRelease, c.servicePrevious, "active", c.serviceLabel)
	if err != nil {
		return fmt.Errorf("service after restart: %w", err)
	}
	c.step("ok  service started again after a restart")
	_, err = c.runService("remove", "--host", hostName)
	if err != nil {
		return err
	}
	state, err := c.serviceStatus()
	if err != nil {
		return err
	}
	output, err := c.run("status", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	var node serviceStatus
	err = json.Unmarshal(output, &node)
	if err != nil {
		return err
	}
	if state.Current != "" || state.Previous != "" || len(node.Services) != 0 {
		return fmt.Errorf("after removal: service current %q, previous %q, node services %v", state.Current, state.Previous, node.Services)
	}
	c.step("ok  service removed")
	return nil
}
