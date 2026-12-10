package contact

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
		if strings.HasPrefix(line, module) {
			packages = append(packages, strings.TrimPrefix(line, module))
		}
	}
	return packages
}

// GoHost and the proxy are separate programs that share only libraries, so
// the code of one never runs in the other. They talk only through this
// package.
func TestBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	// The proxy's folder is inside GoHost's, so GoHost is also refused it.
	for program, rule := range map[string]struct{ allowed, refused []string }{
		"gohost/proxy": {allowed: []string{"gohost/proxy", "src/lib/"}},
		"gohost":       {allowed: []string{"gohost", "src/lib/"}, refused: []string{"gohost/proxy"}},
	} {
		packages := dependencies(t, program)
		contact := false
		for _, p := range packages {
			if !hasPrefix(p, rule.allowed) || hasPrefix(p, rule.refused) {
				t.Errorf("%s is built with %s", program, p)
			}
			contact = contact || p == "src/lib/contact"
		}
		if !contact {
			t.Errorf("%s does not use package contact", program)
		}
	}
	// The libraries they share belong to neither.
	for _, p := range dependencies(t, "src/lib/contact") {
		if !strings.HasPrefix(p, "src/lib/") {
			t.Errorf("package contact is built with %s", p)
		}
	}
}

func hasPrefix(p string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if p == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(p, strings.TrimSuffix(prefix, "/")+"/") {
			return true
		}
	}
	return false
}
