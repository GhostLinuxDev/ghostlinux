package main

// The recovery group: rejected and crashing releases, rollback, recovery
// from a bad boot, interrupted uploads, a power cut and a crash during a slow
// health check.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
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
