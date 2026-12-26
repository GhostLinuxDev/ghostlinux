package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

// gohost.env is read only when private, and a name it does not know is
// refused. An app with none has no values.
func TestReadGohost(t *testing.T) {
	dir := t.TempDir()
	values, err := ReadGohost(dir)
	if err != nil || len(values) != 0 {
		t.Fatalf("an app with no gohost.env gave %v, %v", values, err)
	}
	err = os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	testutil.NoError(t, err)
	path := filepath.Join(dir, gohostFileName)
	err = os.WriteFile(path, []byte("LOGD_URL=https://logs.example.com\nLOGD_KEY=key\n"), 0600)
	testutil.NoError(t, err)
	values, err = ReadGohost(dir)
	testutil.NoError(t, err)
	if values["LOGD_URL"] != "https://logs.example.com" || values["LOGD_KEY"] != "key" {
		t.Errorf("read %v", values)
	}
	err = os.Chmod(path, 0644)
	testutil.NoError(t, err)
	_, err = ReadGohost(dir)
	if err == nil {
		t.Error("a gohost.env others can read was accepted")
	}
	err = os.WriteFile(path, []byte("LOG_KEY=key\n"), 0600)
	testutil.NoError(t, err)
	err = os.Chmod(path, 0600)
	testutil.NoError(t, err)
	_, err = ReadGohost(dir)
	if err == nil {
		t.Error("an unknown name in gohost.env was accepted")
	}
}
