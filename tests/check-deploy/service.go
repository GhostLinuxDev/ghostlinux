package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
)

// serviceName is the background service the check deploys beside the app.
const serviceName = "sleeper"

// The sleeper starts immediately, so a short settling period suffices.
const serviceSettle = "1s"

// Name-derived UIDs must survive restarts.
var serviceUID = uids.ServiceUser(serviceName)

func (c *checker) expectService(current, previous, activation, label string) error {
	state, err := c.statusIn(c.service.dir)
	if err != nil {
		return err
	}
	if state.Current != current || state.Previous != previous || state.Activation.State != activation {
		return fmt.Errorf("service current %q, previous %q, state %q; want %q, %q, %q",
			state.Current, state.Previous, state.Activation.State, current, previous, activation)
	}
	want := fmt.Sprintf("sleeper %s uid=%d env=0 pid1=init app=denied data=absent", label, serviceUID)
	if !slicesContain(state.Logs, want) {
		return fmt.Errorf("the service's lines do not include %q: %q", want, state.Logs)
	}
	node, err := c.status()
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
	first, firstLabel, err := c.deployFixture(c.service, "")
	if err != nil {
		return err
	}
	err = c.expectService(first, "", "active", firstLabel)
	if err != nil {
		return fmt.Errorf("first service deploy: %w", err)
	}
	c.serviceLabel, c.serviceRelease, c.servicePrevious = firstLabel, first, ""
	c.step("ok  background service deployed, as a user of its own that cannot read or signal the app, with no environment and the host's /proc")
	return nil
}

// An early exit must restore the running service. A healthy replacement must persist.
func (c *checker) checkServiceReplacement() error {
	first, firstLabel := c.serviceRelease, c.serviceLabel
	exiting, _, err := c.deployFixture(c.service, "-X main.exitEarly=true")
	if err == nil {
		return errors.New("a service release that exits at once was accepted")
	}
	state, err := c.statusIn(c.service.dir)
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

	second, secondLabel, err := c.deployFixture(c.service, "")
	if err != nil {
		return err
	}
	err = c.expectService(second, first, "active", secondLabel)
	if err != nil {
		return fmt.Errorf("second service deploy: %w", err)
	}
	c.serviceLabel, c.serviceRelease, c.servicePrevious = secondLabel, second, first
	c.step("ok  healthy service replaced the original release")
	return nil
}

func (c *checker) checkServiceAfterRestart() error {
	err := c.expectService(c.serviceRelease, c.servicePrevious, "active", c.serviceLabel)
	if err != nil {
		return fmt.Errorf("service after restart: %w", err)
	}
	c.step("ok  service started again after a restart")
	return nil
}
