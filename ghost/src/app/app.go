// Package app holds the commands of ghost, which sets up nodes and deploys
// releases to them.
package app

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
)

// Run runs the command in args and returns the process's exit code.
func Run(args []string) int {
	var log outputlog.Log
	err := run(args, &log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost:", err)
	}
	log.Stop()
	return exit.Code(err)
}

// run runs the command. It starts log once it knows the folder to keep it in,
// and leaves stopping it to the caller, so that the log holds an error too.
func run(args []string, log *outputlog.Log) error {
	command := "help"
	if len(args) != 0 {
		command = args[0]
	}
	line, err := readOptions(command, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	return runCommand(log, args, command, line)
}

// runCommand runs command with what its command line says. Every command
// but help, version, init, release, root and keys runs in an app folder, and
// keeps its log there.
func runCommand(log *outputlog.Log, args []string, command string, line commandLine) error {
	switch command {
	case "help", "-h", "--help":
		return runHelp()
	case "version":
		err := noArguments(line)
		if err != nil {
			return err
		}
		return runVersion(line.asJSON)
	case "init":
		err := noArguments(line)
		if err != nil {
			return err
		}
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		return runInit(log, args, dir, line.keys, line.asJSON)
	case "release":
		subcommand, rest := subcommandOf(line)
		return runRelease(log, args, subcommand, rest, line.release)
	case "root":
		subcommand, rest := subcommandOf(line)
		return runRoot(subcommand, rest, line.keyList.rootOptions)
	case "keys":
		subcommand, rest := subcommandOf(line)
		return runKeys(subcommand, rest, line.keyList)
	}
	// Only deploy accepts a positional host instead of --host.
	if command == "deploy" {
		options, err := hostArgument(line)
		if err != nil {
			return err
		}
		line.hosts, line.arguments = options, nil
	}
	dir, app, err := appFolder(log, args, line)
	if err != nil {
		return err
	}
	switch command {
	case "passphrase":
		return runPassphrase(app.Secrets, line.removePassphrase)
	case "enrol":
		return runEnrol(dir, app, line.hosts, line.enrol)
	case "build":
		return runBuild(dir, app, line.noSign, line.verbose, line.asJSON)
	case "deploy":
		return runDeploy(dir, app, line.hosts, line.deploy)
	case "rollback":
		return runRollback(dir, app, line.hosts, line.rollbackTo)
	case "status":
		return runStatus(dir, app, line.hosts)
	case "remove":
		return runRemove(app, line.hosts)
	case "upgrade":
		return runUpgrade(dir, app, line.hosts, line.upgrade)
	case "restart":
		return runRestart(app, line.hosts)
	case "unlock":
		return runUnlock(app, line.hosts, line.unlockFor)
	}
	return exit.Usage(fmt.Errorf("unknown command %q", command))
}

// appFolder finds the app folder ghost runs in, after checking the command
// was given no arguments, and keeps the command's log there.
func appFolder(log *outputlog.Log, args []string, line commandLine) (string, config.App, error) {
	err := noArguments(line)
	if err != nil {
		return "", config.App{}, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", config.App{}, err
	}
	dir, app, err := config.Find(dir)
	if err != nil {
		return "", app, exit.Usage(err)
	}
	log.Start(outputlog.AppFolder(dir), args)
	return dir, app, nil
}
