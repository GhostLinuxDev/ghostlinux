package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// helperName is the helper the check deploys for the app to run.
const helperName = "echoer"

// appUID is the user every app runs as, and so the user its helpers run as.
const appUID = 65534

// Report the helper's UID and environment as seen from the app.
const echoerSource = `package main

import (
	"fmt"
	"os"
)

var build string

func main() {
	fmt.Printf("echoer %s uid=%d env=%d\n", build, os.Getuid(), len(os.Environ()))
}
`

func (c *checker) prepareHelper() error {
	err := os.MkdirAll(c.helperSource, 0755)
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(c.helperSource, "main.go"), []byte(echoerSource), 0644)
	if err != nil {
		return err
	}
	err = os.MkdirAll(filepath.Join(c.helperDir, "secrets"), 0700)
	if err != nil {
		return err
	}
	node := map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort))}
	data, err := json.MarshalIndent(map[string]any{
		"schema": 1, "name": helperName, "kind": "helper",
		"hosts": map[string]any{hostName: node}, "secrets": c.secrets,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.helperDir, "secrets", "ghost.json"), data, 0600)
}

type helperStatus struct {
	status
	Kind     string            `json:"kind"`
	Helpers  map[string]string `json:"helpers"`
	Services map[string]string `json:"services"`
}

// runHelper runs ghost in the helper's folder.
func (c *checker) runHelper(args ...string) ([]byte, error) {
	return c.ghost.Run(c.ctx, c.log, c.helperDir, args...)
}

func (c *checker) deployHelper() error {
	c.build++
	label := fmt.Sprintf("%s-h%d", c.nonce, c.build)
	err := writeMakefile(c.helperDir, c.helperSource, "-s -w -X main.build="+label)
	if err != nil {
		return err
	}
	output, err := c.runHelper("build", "--json")
	if err != nil {
		return err
	}
	var manifest struct {
		// Release is the release's ID, which a node names it by.
		Release string `json:"release"`
		Kind    string `json:"kind"`
	}
	err = json.Unmarshal(output, &manifest)
	if err != nil {
		return fmt.Errorf("read the helper's build output: %w", err)
	}
	if manifest.Kind != "helper" {
		return fmt.Errorf("the helper's manifest has kind %q", manifest.Kind)
	}
	_, err = c.runHelper("deploy", "--host", hostName, "--no-build")
	if err != nil {
		return err
	}
	c.helperRelease, c.helperLabel = manifest.Release, label
	return nil
}

// Helpers must be selected without a running process or service listing.
func (c *checker) expectHelperStored() error {
	var state helperStatus
	output, err := c.runHelper("status", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	err = json.Unmarshal(output, &state)
	if err != nil {
		return err
	}
	if state.Kind != "helper" || state.Current != c.helperRelease || state.Activation.State != "active" || len(state.Logs) != 0 {
		return fmt.Errorf("helper status: kind %q, current %q, state %q, %d lines of output; want a helper with %q active and no output",
			state.Kind, state.Current, state.Activation.State, len(state.Logs), c.helperRelease)
	}
	output, err = c.run("status", "--host", hostName, "--json")
	if err != nil {
		return err
	}
	var node helperStatus
	err = json.Unmarshal(output, &node)
	if err != nil {
		return err
	}
	_, service := node.Services[helperName]
	if node.Helpers[helperName] != c.helperRelease || service {
		return fmt.Errorf("the app's status lists helpers %v and services %v, want the helper %s at %q only", node.Helpers, node.Services, helperName, c.helperRelease)
	}
	return nil
}

// Wait for app restart before checking helper output, UID and environment.
func (c *checker) expectHelper() error {
	want := fmt.Sprintf("%s=echoer %s uid=%d env=0", helperName, c.helperLabel, appUID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		home, err := c.appHomeOn(c.httpsPort)
		if err == nil && home.Helpers == want {
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("the app's helpers reported %q, want %q", home.Helpers, want)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Keep the helper in ghost.json after testing the missing dependency.
func (c *checker) checkHelperDeploy(running string) error {
	c.helpers = []string{helperName}
	_, err := c.deploy("", healthPath)
	if err == nil {
		return errors.New("an app release that lists a helper the node lacks was accepted")
	}
	if !strings.Contains(err.Error(), "helper "+helperName) {
		return fmt.Errorf("an app release that lists a missing helper was refused without naming it: %w", err)
	}
	err = c.expect(running, "", "active")
	if err != nil {
		return fmt.Errorf("after the refused release: %w", err)
	}
	c.step("ok  app release that lists a helper the node lacks was refused at upload, by name")

	err = c.deployHelper()
	if err != nil {
		return err
	}
	err = c.expectHelperStored()
	if err != nil {
		return err
	}
	c.step("ok  helper deployed: stored among the services, never started")
	return nil
}

// Updating a required helper restarts the app. Removing it must fail.
func (c *checker) checkHelper() error {
	err := c.expectHelper()
	if err != nil {
		return err
	}
	c.step("ok  app ran its helper from /helpers, as its own user with an empty environment")

	before, err := c.status()
	if err != nil {
		return err
	}
	err = c.deployHelper()
	if err != nil {
		return err
	}
	err = errors.Join(c.expectHelperStored(), c.expectHelper())
	if err != nil {
		return fmt.Errorf("second helper release: %w", err)
	}
	after, err := c.status()
	if err != nil {
		return err
	}
	if after.Current != before.Current || after.Restarts <= before.Restarts {
		return fmt.Errorf("after a new helper release the app runs %q with %d restarts, was %q with %d", after.Current, after.Restarts, before.Current, before.Restarts)
	}
	c.step("ok  new helper release restarted the app, which then ran the new helper")

	_, err = c.runHelper("remove", "--host", hostName)
	if err == nil {
		return errors.New("a helper that the running app lists was removed")
	}
	if !strings.Contains(err.Error(), "lists this helper") {
		return fmt.Errorf("removing a helper in use failed another way: %w", err)
	}
	err = errors.Join(c.expectHelperStored(), c.expectHelper())
	if err != nil {
		return fmt.Errorf("after the refused removal: %w", err)
	}
	c.step("ok  helper that the running app lists could not be removed")
	return nil
}
