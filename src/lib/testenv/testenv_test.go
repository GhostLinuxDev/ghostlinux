package testenv

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

func TestIsolate(t *testing.T) {
	t.Setenv("GHOST_ROOT_PASSPHRASE", "the operator's")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("GIT_CONFIG_GLOBAL", "")
	folder, err := Isolate()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(folder)
	if os.Getenv("GHOST_ROOT_PASSPHRASE") != "" {
		t.Error("kept the operator's root passphrase")
	}
	secrets, err := operator.Dir()
	if err != nil || !strings.HasPrefix(secrets, folder) {
		t.Errorf("ghost's secrets folder is %s, %v; want one in %s", secrets, err, folder)
	}
	request, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := http.ProxyFromEnvironment(request)
	if err != nil || proxy == nil || proxy.String() != Unreachable {
		t.Errorf("the proxy for example.com is %v, %v", proxy, err)
	}
	output, err := exec.Command("git", "config", "--global", "user.email").Output()
	if err != nil || strings.TrimSpace(string(output)) != "test@example.com" {
		t.Errorf("git's global user is %q, %v", output, err)
	}
	if filepath.Dir(os.Getenv("GIT_CONFIG_GLOBAL")) != folder {
		t.Errorf("git's global config is %s", os.Getenv("GIT_CONFIG_GLOBAL"))
	}
}
