package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
)

// runConfigName is the file of an app's settings on this machine, relative to
// the app folder, in the form of the config a deploy sends to a node.
const runConfigName = "secrets/local.env"

// runApp runs the app on this machine with go run, from its folder, in place
// of ghost: the app gets the terminal, its signals and the exit code. args go
// to the app, and with none it gets "run" from ghost.json.
func runApp(dir string, config appConfig, args []string) error {
	if config.Kind == kindService {
		return commandError{2, errors.New("ghost run builds and runs a Go app: a service has an executable of its own")}
	}
	goPath, err := exec.LookPath("go")
	if err != nil {
		return err
	}
	err = os.Chdir(dir)
	if err != nil {
		return err
	}
	argv := runArguments(config, args)
	env := runEnvironment(os.Environ(), dir, exists(filepath.Join(dir, runConfigName)))
	err = syscall.Exec(goPath, argv, env)
	return fmt.Errorf("run %s: %w", strings.Join(argv, " "), err)
}

// runArguments returns the go command that runs the app, with args for the
// app, or those in ghost.json when there are none.
func runArguments(config appConfig, args []string) []string {
	argv := []string{"go", "run"}
	if len(config.Build.Tags) != 0 {
		argv = append(argv, "-tags", strings.Join(config.Build.Tags, ","))
	}
	argv = append(argv, config.Build.Package)
	if len(args) == 0 {
		args = config.Run
	}
	return append(argv, args...)
}

// runEnvironment returns env for the app. When the app folder has a
// secrets/local.env it is named as the app's config file, as GoHost names the
// one on a node, unless env already names one.
func runEnvironment(env []string, dir string, hasConfig bool) []string {
	if !hasConfig {
		return env
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, config.FileVariable+"=") {
			return env
		}
	}
	// A copy, so that the caller's slice is not appended to in place.
	env = append([]string{}, env...)
	return append(env, config.FileVariable+"="+filepath.Join(dir, runConfigName))
}
