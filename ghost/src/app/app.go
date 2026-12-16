// Package app holds the commands of ghost, which sets up nodes and deploys
// releases to them.
package app

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const usage = `Usage: ghost <command> [options]

Commands:
  init        Create app configuration and optionally generate a deploy key.
  passphrase  Set, change or remove the passphrase on the deploy key.
  root        ghost root new [label] makes a root key, sealed with a passphrase, and signs
              the first version of the key list with it, naming the deploy key.
              ghost root add <label> makes another root and adds it to the list.
              ghost root remove <label or fingerprint> signs one without that root.
  keys        Show the key list. ghost keys add <key or .pub file> signs the next version
              with a key added, by default with the scopes of a deploy key.
              ghost keys remove <label or fingerprint> signs one without it.
  release     For the project's releases, run in the ghostlinux checkout at a release's tag.
              ghost release verify <version> builds the release with make release-hashes,
              checks its files are those CI built, and signs their manifest with the deploy key.
              ghost release publish <version> attaches them to the tag's release on GitHub,
              then points the testing channel at it.
              ghost release promote <channel> <version> points a channel at a published release.
  enrol       Sign a certificate for a host's own key, or renew it. It needs --host.
              With --rekey the host makes a new key and switches to it.
  build       Run make ghost-build, which must write a static Linux executable to bin/app,
              and sign its release manifest.
  deploy      Upload a signed release and activate it on GoHost.
              ghost deploy deploys to each host in turn, ghost deploy <host> to that one.
  rollback    Activate an earlier release on GoHost.
  status      Show the running release, rollback history, activation state, and where
              the local build is.
  remove      Remove a background service or a helper from a node: stop the service,
              and delete the releases of either. It needs --host.
  upgrade     Replace the kernel and GoHost on each host together, and restart the node,
              which keeps them only if its app starts again on them. ghost upgrade sends
              the release the hosts' channel names, and --release <version> another, from
              GitHub, checked against its signed manifest. --local sends what make image
              built, and --kernel or --initramfs another file in place of either.
  restart     Restart each host in turn, and say how long each took to come back.
  unlock      Let this machine's address reach a host for a while, when its deploy_from
              leaves it out. It needs --host, and --for sets how long, up to 30m.
  version     Show the Ghost CLI version and build revision.
  help        Show this help.

deploy, rollback, status, upgrade and restart act on every host in ghost.json that is
not marked manual, in name order, and stop at the first to fail. --host names one.

Run ghost <command> --help for command options.`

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
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print machine-readable output")
	verbose := flags.Bool("v", false, "show diagnostic details")
	var keys, noSign, removeProtection bool
	var deployment hosts.Options
	var deployChoice deployOptions
	var rollbackTarget, component string
	var upgradeChoice upgradeOptions
	var enrolment enrolOptions
	var rootChoice rootOptions
	var keysChoice keysOptions
	var releaseChoice releaseOptions
	var subcommand string
	var unlockFor time.Duration
	rest := args[1:]
	// ghost root and ghost keys name what to do before their options.
	if (command == "root" || command == "keys" || command == "release") && len(rest) != 0 && !strings.HasPrefix(rest[0], "-") {
		subcommand, rest = rest[0], rest[1:]
	}
	// ghost upgrade once named a part to upgrade, gohost or kernel, which is
	// refused now that both go together.
	if command == "upgrade" && len(rest) != 0 && !strings.HasPrefix(rest[0], "-") {
		component, rest = rest[0], rest[1:]
	}
	// ghost deploy may name its host before its options.
	var deployTarget string
	if command == "deploy" && len(rest) != 0 && !strings.HasPrefix(rest[0], "-") {
		deployTarget, rest = rest[0], rest[1:]
	}
	switch command {
	case "init":
		flags.BoolVar(&keys, "keys", false, "generate a deploy key pair")
	case "build":
		flags.BoolVar(&noSign, "no-sign", false, "build without signing the release")
	case "deploy", "rollback", "status", "enrol", "remove", "upgrade", "restart", "unlock":
		flags.StringVar(&deployment.Host, "host", "", "the one host in ghost.json to act on, in place of every host not marked manual")
		timeout := time.Minute
		if command == "deploy" || command == "upgrade" || command == "restart" {
			// A deploy includes a slow upload and the health check, an
			// upgrade a slow upload and a restart, and a restart the time a
			// node takes to stop and boot.
			timeout = 3 * time.Minute
		}
		flags.DurationVar(&deployment.Timeout, "timeout", timeout, "timeout for remote operations")
		if command == "deploy" {
			flags.BoolVar(&deployChoice.noBuild, "no-build", false, "use the existing signed artifacts")
			flags.BoolVar(&deployChoice.allowDirty, "allow-dirty", false, "allow uncommitted changes in the app folder")
			flags.BoolVar(&deployChoice.dryRun, "dry-run", false, "check release and target without uploading")
		} else if command == "rollback" {
			flags.StringVar(&rollbackTarget, "to", "", "release ID, or at least its first 12 characters")
		} else if command == "upgrade" {
			flags.StringVar(&upgradeChoice.release, "release", "", "project release to send, such as 2026.12.2, downloaded from GitHub and checked against its signed manifest (default the one the hosts' channel names)")
			flags.BoolVar(&upgradeChoice.local, "local", false, "send the kernel and boot file make image built, in output/, as a local build")
			flags.StringVar(&upgradeChoice.kernel, "kernel", "", "with --local, the kernel to send in place of output/bzImage")
			flags.StringVar(&upgradeChoice.initramfs, "initramfs", "", "with --local, the boot file to send in place of output/initramfs-node.cpio.gz")
		} else if command == "unlock" {
			flags.DurationVar(&unlockFor, "for", 10*time.Minute, "how long the host lets this machine's address in, from 1m to 30m")
		} else if command == "enrol" {
			flags.StringVar(&enrolment.names, "names", "", "more names or addresses for the certificate, separated by commas")
			flags.StringVar(&enrolment.fingerprint, "fingerprint", "", "the node key fingerprint from the host's console, for a host not yet enrolled")
			flags.BoolVar(&enrolment.rekey, "rekey", false, "have an enrolled host make a new node key and switch to it")
			flags.BoolVar(&enrolment.force, "force", false, "send settings whose deploy_from leaves out the address ghost connects from")
			flags.StringVar(&enrolment.code, "code", "", "the claim code from the console of a node that holds no roots, to claim it")
		}
	case "root":
		flags.StringVar(&rootChoice.root, "root", "", "label of the root that signs, if more than one is on this machine")
		flags.StringVar(&rootChoice.rootFile, "root-file", "", "sealed root key that signs, kept elsewhere, such as on a USB stick")
	case "keys":
		flags.StringVar(&keysChoice.root, "root", "", "label of the root that signs, if more than one is on this machine")
		flags.StringVar(&keysChoice.rootFile, "root-file", "", "sealed root key that signs, kept elsewhere, such as on a USB stick")
		flags.StringVar(&keysChoice.label, "label", "", "whose key it is, such as laptop or ci")
		flags.StringVar(&keysChoice.scopes, "scopes", "", "scopes of the key, separated by commas: deploy, enrol, settings and release (default all four)")
		flags.StringVar(&keysChoice.apps, "apps", "", "apps the key may deploy, separated by commas (default all)")
		flags.StringVar(&keysChoice.expires, "expires", "", "date the key stops working, such as 2027-12-31 (default never)")
	case "release":
		flags.StringVar(&releaseChoice.ghost, "ghost", "", "oldest ghost that can upgrade nodes to the release, such as v0.1.0 (default the newest v tag before it)")
		flags.StringVar(&releaseChoice.channel, "channel", release.Testing, "channel ghost release publish points at the release")
	case "passphrase":
		flags.BoolVar(&removeProtection, "remove", false, "store the key without a passphrase")
	case "version":
	default:
		return exit.Usage(fmt.Errorf("unknown command %q", command))
	}
	if err := flags.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return exit.Usage(err)
	}
	extra := flags.Args()
	if command == "release" {
		return releaseCommand(log, args, subcommand, extra, releaseChoice)
	}
	if command == "root" {
		return runRoot(subcommand, extra, rootChoice)
	}
	if command == "keys" {
		keysChoice.asJSON = *asJSON
		return runKeys(subcommand, extra, keysChoice)
	}
	// ghost deploy may name its host after its options instead.
	if command == "deploy" && deployTarget == "" && len(extra) == 1 {
		deployTarget, extra = extra[0], nil
	}
	if len(extra) != 0 {
		return exit.Usage(fmt.Errorf("unexpected argument %q", extra[0]))
	}
	if deployTarget != "" {
		if deployment.Host != "" && deployment.Host != deployTarget {
			return exit.Usage(fmt.Errorf("host named twice: %q and --host %q", deployTarget, deployment.Host))
		}
		deployment.Host = deployTarget
	}
	if command == "version" {
		return printVersion(*asJSON)
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	if command == "init" {
		publicKey, makefile, err := initialize(dir, keys)
		if err != nil {
			return err
		}
		// Only now is dir an app's folder, to keep a log in.
		log.Start(outputlog.AppFolder(dir), args)
		if *asJSON {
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

	dir, app, err := config.Find(dir)
	if err != nil {
		return exit.Usage(err)
	}
	deployment.JSON, deployment.Verbose = *asJSON, *verbose
	log.Start(outputlog.AppFolder(dir), args)
	if command == "passphrase" && removeProtection {
		return unprotectDeployKey(app.Secrets)
	}
	if command == "passphrase" {
		return protectDeployKey(app.Secrets)
	}
	if command == "enrol" {
		return enrol(dir, app, deployment, enrolment)
	}
	switch command {
	case "deploy":
		return deploy(dir, app, deployment, deployChoice)
	case "rollback":
		return rollback(dir, app, deployment, rollbackTarget)
	case "status":
		return showStatus(dir, app, deployment)
	case "remove":
		return removeService(app, deployment)
	case "upgrade":
		if component != "" {
			return exit.Usage(fmt.Errorf("ghost upgrade sends the kernel and GoHost together, and takes no %q: use ghost upgrade --local, with --kernel or --initramfs to send another file in place of either", component))
		}
		return upgrade(dir, app, deployment, upgradeChoice)
	case "restart":
		return restart(app, deployment)
	case "unlock":
		return unlockHost(app, deployment, unlockFor)
	}
	return build(dir, app, noSign, *verbose, *asJSON)
}
