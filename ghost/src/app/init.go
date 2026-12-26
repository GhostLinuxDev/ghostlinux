package app

import (
	"cmp"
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

// Start logging only after the directory becomes an app.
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

const makefileName = "Makefile"

const goMakefile = `# ghost build and ghost deploy run make ghost-build, which must write a static
# Linux executable for x86-64 to bin/app.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -mod=readonly -ldflags='-s -w' -o bin/app .
`

// initialize creates ghost.json, adds a missing Makefile and optionally generates
// a deploy key.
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
	err = cmp.Or(encoder.Encode(app), f.Close())
	if err != nil {
		os.Remove(name)
		return "", false, err
	}
	if keys {
		// New apps default to the operator's secrets folder.
		secrets, err := operator.Dir()
		if err == nil {
			publicKey, err = signing.Generate(secrets)
		}
		if err != nil {
			os.Remove(name)
			return "", false, exit.Failed(err)
		}
	}
	// A Makefile already there is the app's own, and is left as it is.
	path := filepath.Join(dir, makefileName)
	if config.Exists(path) {
		return publicKey, false, nil
	}
	err = os.WriteFile(path, []byte(goMakefile), 0644)
	return publicKey, err == nil, err
}
