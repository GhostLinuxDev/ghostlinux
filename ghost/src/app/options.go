package app

import (
	"errors"
	"flag"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

type commandLine struct {
	asJSON, verbose bool
	subcommand      string
	arguments       []string

	keys             bool
	noSign           bool
	removePassphrase bool
	remember, forget bool
	unlockFor        time.Duration
	hosts            hosts.Options
	deploy           deployOptions
	upgrade          upgradeOptions
	enrol            enrolOptions
	keyList          keysOptions
	release          releaseOptions
}

// Options may precede or follow the target.
func readOptions(command string, args []string) (commandLine, error) {
	var line commandLine
	rest := args[min(1, len(args)):]
	var first []string
	if len(rest) != 0 && !strings.HasPrefix(rest[0], "-") {
		first, rest = rest[:1], rest[1:]
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.BoolVar(&line.asJSON, "json", false, "print machine-readable output")
	flags.BoolVar(&line.verbose, "v", false, "show diagnostic details")
	// Allow extra time for uploads, health checks and reboots.
	switch command {
	case "help", "-h", "--help", "version":
	case "init":
		flags.BoolVar(&line.keys, "keys", false, "generate a deploy key pair")
	case "build":
		flags.BoolVar(&line.noSign, "no-sign", false, "build without signing the release")
	case "deploy":
		hostFlags(flags, &line.hosts, 3*time.Minute)
		flags.BoolVar(&line.deploy.noBuild, "no-build", false, "use the existing signed artifacts")
		flags.BoolVar(&line.deploy.allowDirty, "allow-dirty", false, "allow uncommitted changes in the app folder")
		flags.BoolVar(&line.deploy.dryRun, "dry-run", false, "check release and target without uploading")
	case "status":
		hostFlags(flags, &line.hosts, time.Minute)
	case "restart":
		hostFlags(flags, &line.hosts, 3*time.Minute)
	case "upgrade":
		hostFlags(flags, &line.hosts, 3*time.Minute)
		flags.StringVar(&line.upgrade.release, "release", "", "project release to send, such as 2026.12.2, downloaded from GitHub and checked against its signed manifest (default the one the hosts' channel names)")
		flags.BoolVar(&line.upgrade.local, "local", false, "send the kernel and boot file make image built, in output/, as a local build")
		flags.StringVar(&line.upgrade.kernel, "kernel", "", "with --local, the kernel to send in place of output/bzImage")
		flags.StringVar(&line.upgrade.initramfs, "initramfs", "", "with --local, the boot file to send in place of output/initramfs-node.cpio.gz")
	case "unlock":
		hostFlags(flags, &line.hosts, time.Minute)
		flags.DurationVar(&line.unlockFor, "for", 10*time.Minute, "how long the host lets this machine's address in, from 1m to 30m")
	case "enrol":
		hostFlags(flags, &line.hosts, time.Minute)
		flags.StringVar(&line.enrol.names, "names", "", "more names or addresses for the certificate, separated by commas")
		flags.StringVar(&line.enrol.fingerprint, "fingerprint", "", "the node key fingerprint from the host's console, for a host not yet enrolled")
		flags.BoolVar(&line.enrol.force, "force", false, "send settings whose deploy_from leaves out the address ghost connects from")
		flags.StringVar(&line.enrol.code, "code", "", "the claim code from the console of a node that holds no roots, to claim it")
	case "root", "keys":
		flags.StringVar(&line.keyList.root, "root", "", "label of the root that signs, if more than one is on this machine")
		flags.StringVar(&line.keyList.rootFile, "root-file", "", "sealed root key that signs, kept elsewhere, such as on a USB stick")
		if command == "root" {
			break
		}
		flags.StringVar(&line.keyList.label, "label", "", "whose key it is, such as laptop or ci")
		flags.StringVar(&line.keyList.scopes, "scopes", "", "scopes of the key, separated by commas: deploy, enrol, settings and release (default all four)")
		flags.StringVar(&line.keyList.apps, "apps", "", "apps the key may deploy, separated by commas (default all)")
		flags.StringVar(&line.keyList.expires, "expires", "", "date the key stops working, such as 2027-12-31 (default never)")
	case "release":
		flags.StringVar(&line.release.ghost, "ghost", "", "oldest ghost that can upgrade nodes to the release, such as v0.1.0 (default the newest v tag before it)")
		flags.StringVar(&line.release.channel, "channel", release.Testing, "channel ghost release publish points at the release")
	case "passphrase":
		if runtime.GOOS == "darwin" {
			flags.BoolVar(&line.remember, "remember", false, "save the deploy key passphrase in Keychain (macOS only)")
			flags.BoolVar(&line.forget, "forget", false, "delete the saved deploy key passphrase from Keychain (macOS only)")
		}
		flags.BoolVar(&line.removePassphrase, "remove", false, "store the key without a passphrase")
	default:
		return line, exit.Usage(fmt.Errorf("unknown command %q", command))
	}
	err := flags.Parse(rest)
	if errors.Is(err, flag.ErrHelp) {
		return line, err
	}
	if err != nil {
		return line, exit.Usage(err)
	}
	if (line.remember && line.forget) || (line.removePassphrase && (line.remember || line.forget)) {
		return line, exit.Usage(errors.New("choose only one of --remember, --forget and --remove"))
	}
	arguments := slices.Concat(first, flags.Args())
	switch command {
	case "release", "root", "keys":
		if len(arguments) > 0 {
			line.subcommand, line.arguments = arguments[0], arguments[1:]
		}
	case "help", "-h", "--help":
	case "deploy":
		if len(arguments) > 1 {
			return line, exit.Usage(fmt.Errorf("unexpected argument %q", arguments[1]))
		}
		if len(arguments) == 1 {
			if host := line.hosts.Host; host != "" && host != arguments[0] {
				return line, exit.Usage(fmt.Errorf("host named twice: %q and --host %q", arguments[0], host))
			}
			line.hosts.Host = arguments[0]
		}
	default:
		if len(arguments) != 0 {
			return line, exit.Usage(fmt.Errorf("unexpected argument %q", arguments[0]))
		}
	}
	line.hosts.JSON, line.hosts.Verbose = line.asJSON, line.verbose
	line.keyList.asJSON = line.asJSON
	return line, nil
}

func hostFlags(flags *flag.FlagSet, options *hosts.Options, timeout time.Duration) {
	flags.StringVar(&options.Host, "host", "", "the one host in ghost.json to act on, in place of every host not marked manual")
	flags.DurationVar(&options.Timeout, "timeout", timeout, "timeout for remote operations")
}
