package route

import (
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/ghostlinuxdev/ghostlinux/"

// dependencies returns the packages of this module that the program at path
// is built from, as it is built for a node.
func dependencies(t *testing.T, path string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", module+path)
	cmd.Env = append(cmd.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v", path, err)
	}
	var packages []string
	for _, line := range strings.Fields(string(output)) {
		if strings.HasPrefix(line, module) || line == "net/http" || line == "crypto/tls" || line == "os/exec" {
			packages = append(packages, strings.TrimPrefix(line, module))
		}
	}
	return packages
}

// Each program must stand alone. The HTTP and TLS stacks belong only
// in the two unprivileged programs. The proxy has no init protocol.
func TestBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	for _, name := range []string{"gohost/init", "gohost/manager", "gohost/proxy"} {
		for _, p := range dependencies(t, name) {
			if strings.HasPrefix(p, "gohost/") && p != name && !strings.HasPrefix(p, name+"/") {
				t.Errorf("%s imports %s", name, p)
			}
			if name == "gohost/init" && (p == "net/http" || p == "crypto/tls") {
				t.Errorf("init imports %s", p)
			}
			if name != "gohost/init" && p == "os/exec" {
				t.Errorf("%s can launch processes", name)
			}
			if strings.HasPrefix(p, "src/tests/") {
				t.Errorf("%s imports test code %s", name, p)
			}
			if name == "gohost/proxy" && (p == "src/lib/initcontact" || p == "src/lib/identity") {
				t.Errorf("proxy imports %s", p)
			}
		}
	}
}
