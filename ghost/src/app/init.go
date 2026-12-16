package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// buildTarget is the make target that builds the app's executable to
// binaryName, in whatever language the app is written.
const buildTarget = "ghost-build"

// binaryName is the app's executable, relative to the app folder.
const binaryName = "bin/app"

// makefileName is the Makefile ghost init writes for a Go app when the
// folder has none.
const makefileName = "Makefile"

const goMakefile = `# ghost build and ghost deploy run make ghost-build, which must write a static
# Linux executable for x86-64 to bin/app.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -mod=readonly -ldflags='-s -w' -o bin/app .
`

// initialize writes ghost.json, and a Makefile that builds a Go app when the
// folder has none, which it reports in makefile. With keys it also makes a
// deploy key, and returns its public key.
func initialize(dir string, keys bool) (publicKey string, makefile bool, err error) {
	err = config.CheckRuntime(dir)
	if err != nil {
		return "", false, exit.Usage(err)
	}
	name := filepath.Join(dir, config.FileName)
	err = os.MkdirAll(filepath.Dir(name), 0700)
	if err != nil {
		return "", false, exit.Usage(fmt.Errorf("create %s: %w", filepath.Dir(config.FileName), err))
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", false, exit.Usage(fmt.Errorf("create %s: %w", config.FileName, err))
	}
	app := config.App{
		Schema: 1,
		Name:   filepath.Base(dir),
		Health: config.Health{Path: "/health", Timeout: "15s"},
	}
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(app)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		os.Remove(name)
		if writeErr != nil {
			return "", false, writeErr
		}
		return "", false, closeErr
	}
	if keys {
		// A new ghost.json names no secrets folder, so the key goes in the
		// operator's.
		secrets, err := operator.Dir()
		if err != nil {
			os.Remove(name)
			return "", false, exit.Failed(err)
		}
		publicKey, err = signing.Generate(secrets)
		if err != nil {
			os.Remove(name)
			return "", false, exit.Failed(err)
		}
	}
	// A Makefile already there is the app's own, and is left as it is.
	if exists(filepath.Join(dir, makefileName)) {
		return publicKey, false, nil
	}
	err = os.WriteFile(filepath.Join(dir, makefileName), []byte(goMakefile), 0644)
	if err != nil {
		return publicKey, false, err
	}
	return publicKey, true, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
