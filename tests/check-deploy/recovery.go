package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

// Keep the candidate pending through a restart of the active app. Allow for 2s
// then 4s backoff and rollback after three crashes in a minute.
const (
	activeCrashAfter  = "4s"
	slowStartDelay    = "12s"
	slowHealthTimeout = "15s"
)

// Start with second active and first retained. Return the final healthy release
// with first still available for rollback.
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

// Trigger rollback by crashing only after the health check passes.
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

// Start from a stopped image with last active and first retained for recovery.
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
	defer func() { vm.Kill() }()
	err = c.recoverByRollback(first)
	if err != nil {
		return fmt.Errorf("recovery by rollback: %w", err)
	}
	c.step("ok  rollback recovered a missing release without a restart")
	err = vm.Shutdown(stopTimeout)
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
	vm.Kill()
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
	return vm.Shutdown(stopTimeout)
}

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

// The active release must restart and serve while the candidate is still awaiting
// health checks.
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

func damageSelection(image, current, previous string) error {
	return rewriteSelection(image, current, previous, "!"+current[1:])
}

// Simulate a missing release while preserving the rollback target.
func selectMissingRelease(image, current, previous string) error {
	first := "0"
	if strings.HasPrefix(current, first) {
		first = "1"
	}
	return rewriteSelection(image, current, previous, first+current[1:])
}

// Replace equal-length bytes on a stopped disk to preserve filesystem metadata.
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

// The disposable init kills the manager on the first restart of this release.
func (c *checker) checkManagerRestart(vm *qemu.Machine) error {
	c.healthTimeout = "15s"
	good, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	err = vm.Wait(c.ctx, 30*time.Second, func() error {
		return c.expect(good, "", "active")
	})
	if err != nil {
		return err
	}
	c.step("ok  first deploy is serving HTTPS")
	bad, err := c.deploy("-X main.crashAfter=7s", healthPath)
	if err != nil {
		return err
	}
	err = vm.Wait(c.ctx, 40*time.Second, func() error {
		data, err := os.ReadFile(vm.Console)
		if err != nil {
			return err
		}
		if !bytes.Contains(data, []byte("check-manager: killed manager")) || bytes.Count(data, []byte("GoHost deploy: serving mTLS")) < 2 {
			return errors.New("waiting for a replacement manager")
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.step("ok  manager restarted after the first app crash")
	quiet := *c
	quiet.log = io.Discard
	err = vm.Wait(c.ctx, 45*time.Second, func() error {
		state, err := quiet.status()
		if err != nil {
			return err
		}
		if state.Activation.SHA256 != bad || state.Activation.State != "rolled_back" {
			return fmt.Errorf("expected automatic rollback, got %q after %d restarts", state.Activation.State, state.Restarts)
		}
		return quiet.expect(good, "", "rolled_back")
	})
	if err != nil {
		return err
	}
	data, err := os.ReadFile(vm.Console)
	if err != nil {
		return err
	}
	// Count launches before rollback, including the initial healthy app.
	if n := bytes.Count(data, []byte("\nGoHost app listening on ")); n != 5 {
		return fmt.Errorf("saw %d app starts, want original, three crashes and rollback", n)
	}
	c.step("ok  three crashes across the manager restart rolled back to the healthy app")
	return vm.Shutdown(stopTimeout)
}
