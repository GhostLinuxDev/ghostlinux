package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// helperName is the helper the check deploys for the app to run.
const helperName = "echoer"

// appUID is the user every app runs as, and so the user its helpers run as.
const appUID = 65534

func (c *checker) deployHelper() error {
	id, label, err := c.deployFixture(c.helper, "")
	if err != nil {
		return err
	}
	c.helperRelease, c.helperLabel = id, label
	return nil
}

// Helpers must be selected without a running process or service listing.
func (c *checker) expectHelperStored() error {
	state, err := c.statusIn(c.helper.dir)
	if err != nil {
		return err
	}
	want := fmt.Sprintf("GoHost helper %s %.12s: activation succeeded", helperName, c.helperRelease)
	if state.Kind != "helper" || state.Current != c.helperRelease || state.Activation.State != "active" || !slicesContain(state.Logs, want) {
		return fmt.Errorf("helper status: kind %q, current %q, state %q, logs %q; want a helper with %q active and its activation logged",
			state.Kind, state.Current, state.Activation.State, state.Logs, c.helperRelease)
	}
	node, err := c.status()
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
	err = c.updateHelperWhileServing(before.Current)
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

	_, err = c.ghost.Run(c.ctx, c.log, c.helper.dir, "remove", "--host", hostName)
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

// A helper update must keep serving the same app throughout the handover.
func (c *checker) updateHelperWhileServing(release string) error {
	done := make(chan error, 1)
	go func() { done <- c.deployHelper() }()
	for {
		version, err := c.appVersion()
		if err == nil && version != release {
			err = fmt.Errorf("served %q, want %q", version, release)
		}
		if err != nil {
			return errors.Join(fmt.Errorf("during helper update: %w", err), <-done)
		}
		select {
		case err := <-done:
			return err
		case <-time.After(50 * time.Millisecond):
		}
	}
}
