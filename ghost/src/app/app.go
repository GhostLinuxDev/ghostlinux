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

type commandError struct {
	code int
	err  error
}

func (e commandError) Error() string { return e.err.Error() }

func (e commandError) Unwrap() error { return e.err }

// Run runs the command in args and returns the process's exit code.
func Run(args []string) int {
	var log outputLog
	err := run(args, &log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost:", err)
	}
	log.stop()
	if err == nil {
		return 0
	}
	var failure commandError
	if errors.As(err, &failure) {
		return failure.code
	}
	return 1
}

// run runs the command. It starts log for a command whose output is kept, and
// leaves stopping it to the caller, so that the log holds an error too.
func run(args []string, log *outputLog) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print machine-readable output")
	verbose := flags.Bool("v", false, "show diagnostic details")
	var keys, noSign, removeProtection bool
	var deployment deployOptions
	var rollbackTarget, component string
	var upgradeChoice upgradeOptions
	var enrolment enrolOptions
	var keyChange keyOptions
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
		flags.StringVar(&deployment.host, "host", "", "the one host in ghost.json to act on, in place of every host not marked manual")
		timeout := time.Minute
		if command == "deploy" || command == "upgrade" || command == "restart" {
			// A deploy includes a slow upload and the health check, an
			// upgrade a slow upload and a restart, and a restart the time a
			// node takes to stop and boot.
			timeout = 3 * time.Minute
		}
		flags.DurationVar(&deployment.timeout, "timeout", timeout, "timeout for remote operations")
		if command == "deploy" {
			flags.BoolVar(&deployment.noBuild, "no-build", false, "use the existing signed artifacts")
			flags.BoolVar(&deployment.allowDirty, "allow-dirty", false, "allow uncommitted changes in the app folder")
			flags.BoolVar(&deployment.dryRun, "dry-run", false, "check release and target without uploading")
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
	case "root", "keys":
		flags.StringVar(&keyChange.root, "root", "", "label of the root that signs, if more than one is on this machine")
		flags.StringVar(&keyChange.rootFile, "root-file", "", "sealed root key that signs, kept elsewhere, such as on a USB stick")
		if command == "keys" {
			flags.StringVar(&keyChange.label, "label", "", "whose key it is, such as laptop or ci")
			flags.StringVar(&keyChange.scopes, "scopes", "", "scopes of the key, separated by commas: deploy, enrol, settings and release (default all four)")
			flags.StringVar(&keyChange.apps, "apps", "", "apps the key may deploy, separated by commas (default all)")
			flags.StringVar(&keyChange.expires, "expires", "", "date the key stops working, such as 2027-12-31 (default never)")
		}
	case "release":
		flags.StringVar(&releaseChoice.ghost, "ghost", "", "oldest ghost that can upgrade nodes to the release, such as v0.1.0 (default the newest v tag before it)")
		flags.StringVar(&releaseChoice.channel, "channel", release.Testing, "channel ghost release publish points at the release")
	case "passphrase":
		flags.BoolVar(&removeProtection, "remove", false, "store the key without a passphrase")
	case "version":
	default:
		return commandError{2, fmt.Errorf("unknown command %q", command)}
	}
	if err := flags.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return commandError{2, err}
	}
	extra := flags.Args()
	if command == "release" {
		return releaseCommand(subcommand, extra, releaseChoice)
	}
	if command == "root" || command == "keys" {
		keyChange.asJSON = *asJSON
		return keyCommand(command, subcommand, extra, keyChange)
	}
	// ghost deploy may name its host after its options instead.
	if command == "deploy" && deployTarget == "" && len(extra) == 1 {
		deployTarget, extra = extra[0], nil
	}
	if len(extra) != 0 {
		return commandError{2, fmt.Errorf("unexpected argument %q", extra[0])}
	}
	if deployTarget != "" {
		if deployment.host != "" && deployment.host != deployTarget {
			return commandError{2, fmt.Errorf("host named twice: %q and --host %q", deployTarget, deployment.host)}
		}
		deployment.host = deployTarget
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
		if *asJSON {
			created := map[string]string{"config": configName, "public_key": publicKey}
			if makefile {
				created["makefile"] = makefileName
			}
			return json.NewEncoder(os.Stdout).Encode(created)
		}
		fmt.Println("Created", configName)
		if makefile {
			fmt.Printf("Created %s, whose %s target builds a Go app to %s\n", makefileName, buildTarget, binaryName)
		} else {
			fmt.Printf("Kept %s: its %s target must write a static Linux executable to %s\n", makefileName, buildTarget, binaryName)
		}
		if keys {
			fmt.Println("Deploy public key:", publicKey)
		}
		return nil
	}

	dir, config, err := findApp(dir)
	if err != nil {
		return commandError{2, err}
	}
	deployment.asJSON, deployment.verbose = *asJSON, *verbose
	if logsOutput(command) {
		log.start(dir, args)
	}
	if command == "passphrase" && removeProtection {
		return unprotectDeployKey(dir, config)
	}
	if command == "passphrase" {
		return protectDeployKey(dir, config)
	}
	if command == "enrol" {
		return enrol(dir, config, deployment, enrolment)
	}
	switch command {
	case "deploy":
		return deploy(dir, config, deployment)
	case "rollback":
		return rollback(dir, config, deployment, rollbackTarget)
	case "status":
		return showStatus(dir, config, deployment)
	case "remove":
		return removeService(dir, config, deployment)
	case "upgrade":
		if component != "" {
			return commandError{2, fmt.Errorf("ghost upgrade sends the kernel and GoHost together, and takes no %q: use ghost upgrade --local, with --kernel or --initramfs to send another file in place of either", component)}
		}
		return upgrade(dir, config, deployment, upgradeChoice)
	case "restart":
		return restart(dir, config, deployment)
	case "unlock":
		return unlockHost(dir, config, deployment, unlockFor)
	}
	manifest, err := buildApp(dir, config, noSign, *verbose)
	if err != nil {
		return err
	}
	if *asJSON {
		// The manifest, with the release's ID beside it.
		return json.NewEncoder(os.Stdout).Encode(struct {
			releaseManifest
			Release string `json:"release"`
		}{manifest, manifest.releaseID()})
	}
	fmt.Printf("Built %s (release %s, %d bytes)\n", binaryName, shortRelease(manifest.releaseID()), manifest.Size)
	return nil
}

// protectDeployKey sets or changes the passphrase on the deploy key.
func protectDeployKey(dir string, config appConfig) error {
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return commandError{3, err}
	}
	changed, err := setPassphrase(secrets)
	if err != nil {
		return commandError{3, err}
	}
	if changed {
		fmt.Println("Changed the passphrase on the deploy key.")
		return nil
	}
	fmt.Println("The deploy key now needs a passphrase. The public key is unchanged.")
	fmt.Println("Copies of the old key file, such as in backups, still work without one.")
	return nil
}

// unprotectDeployKey removes the passphrase from the deploy key.
func unprotectDeployKey(dir string, config appConfig) error {
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return commandError{3, err}
	}
	removed, err := removePassphrase(secrets)
	if err != nil {
		return commandError{3, err}
	}
	if !removed {
		fmt.Println("The deploy key has no passphrase.")
		return nil
	}
	fmt.Println("The deploy key no longer needs a passphrase. The public key is unchanged.")
	fmt.Println("Anyone with a copy of the key file can now deploy to your hosts.")
	return nil
}
