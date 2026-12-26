package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestKernelCacheInputs(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "build-kernel.sh")
	config := filepath.Join(dir, "kernel.config")
	const block = "# BEGIN kernel config\nmake allnoconfig\n# END kernel config\n"
	const options = "CONFIG_A=y\nCONFIG_TEXT=\"a#b\"\n# CONFIG_B is not set\n"

	writeFile(t, script, "ignored\n"+block+"also ignored\n")
	writeFile(t, config, options)
	check := func() {
		t.Helper()
		out, err := exec.Command("awk", "-f", "../kernel-cache.awk", script, config).CombinedOutput()
		if err != nil {
			t.Fatalf("kernel cache inputs: %v: %s", err, out)
		}
		if want := "make allnoconfig\n" + options; string(out) != want {
			t.Fatalf("inputs %q, want %q", out, want)
		}
	}
	check()
	writeFile(t, script, "\t# BEGIN kernel config\n\n  # setup\nmake allnoconfig\n\t# END kernel config\n")
	writeFile(t, config, "# settings\n  \n\t# more settings\n"+options)
	check()

	writeFile(t, script, "# BEGIN kernel config\nmake allnoconfig\n")
	if err := exec.Command("awk", "-f", "../kernel-cache.awk", script, config).Run(); err == nil {
		t.Fatal("accepted an unterminated kernel config block")
	}
}
