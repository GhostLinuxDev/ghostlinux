package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// ghost init
// Makes dir an app's folder: it writes ghost.json, a Makefile that builds a
// Go app when the folder has none, and with keys a deploy key, and says what
// it made, or with asJSON the same as JSON. Once dir is an app's folder it
// starts log, headed by the command line in args.
func runInit(log *outputlog.Log, args []string, dir string, keys, asJSON bool) error {
	publicKey, makefile, err := initialize(dir, keys)
	if err != nil {
		return err
	}
	log.Start(outputlog.AppFolder(dir), args)
	if asJSON {
		created := map[string]string{"config": config.FileName, "public_key": publicKey}
		if makefile {
			created["makefile"] = makefileName
		}
		return json.NewEncoder(os.Stdout).Encode(created)
	}
	fmt.Println("Created", config.FileName)
	if makefile {
		fmt.Printf("Created %s, whose %s target builds a Go app to %s\n", makefileName, appbuild.Target, appbuild.Binary)
	} else {
		fmt.Printf("Kept %s: its %s target must write a static Linux executable to %s\n", makefileName, appbuild.Target, appbuild.Binary)
	}
	if keys {
		fmt.Println("Deploy public key:", publicKey)
	}
	return nil
}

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
	if config.Exists(filepath.Join(dir, makefileName)) {
		return publicKey, false, nil
	}
	err = os.WriteFile(filepath.Join(dir, makefileName), []byte(goMakefile), 0644)
	if err != nil {
		return publicKey, false, err
	}
	return publicKey, true, nil
}
