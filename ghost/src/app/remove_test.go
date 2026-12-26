package app

import (
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

func TestRemove(t *testing.T) {
	n := enrolledNode(t)
	dir, service := serviceFolder(t, n.app.Secrets, n.app.Hosts)
	err := runDeploy(dir, service, n.options, deployOptions{})
	if err != nil {
		t.Fatalf("deploy the service: %v", err)
	}
	// The app's folder cannot remove it, and its own can.
	err = runRemove(n.app, n.options)
	if exit.Code(err) != exit.CodeUsage || n.agent.stopped {
		t.Fatalf("remove from the app's folder: %v", err)
	}
	// It never removes a service from every host.
	every := n.options
	every.Host = ""
	err = runRemove(service, every)
	if exit.Code(err) != exit.CodeUsage || n.agent.stopped {
		t.Fatalf("remove with no host named: %v", err)
	}
	err = runRemove(service, n.options)
	if err != nil || !n.agent.stopped {
		t.Fatalf("remove: %v", err)
	}
}
