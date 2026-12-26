package app

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// commandLine is what the command line says, for any command: its options,
// and the arguments that are not options.
type commandLine struct {
	asJSON, verbose bool
	arguments       []string

	keys             bool
	noSign           bool
	removePassphrase bool
	rollbackTo       string
	unlockFor        time.Duration
	hosts            hosts.Options
	deploy           deployOptions
	upgrade          upgradeOptions
	enrol            enrolOptions
	keyList          keysOptions
	release          releaseOptions
}

// readOptions reads the options command takes from args. A command may name
// what it acts on before its options, such as ghost deploy production or
// ghost keys add, or after them.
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
	// A deploy includes a slow upload and the health check, an upgrade a slow
	// upload and a restart, and a restart the time a node takes to stop and
	// boot, so they wait longer than other commands that act on hosts.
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
	case "rollback":
		hostFlags(flags, &line.hosts, time.Minute)
		flags.StringVar(&line.rollbackTo, "to", "", "release ID, or at least its first 12 characters")
	case "status", "remove":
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
		flags.BoolVar(&line.enrol.rekey, "rekey", false, "have an enrolled host make a new node key and switch to it")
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
	line.arguments = slices.Concat(first, flags.Args())
	line.hosts.JSON, line.hosts.Verbose = line.asJSON, line.verbose
	line.keyList.asJSON = line.asJSON
	return line, nil
}

// hostFlags adds the options of a command that acts on hosts, which waits
// for each host for timeout unless told otherwise.
func hostFlags(flags *flag.FlagSet, options *hosts.Options, timeout time.Duration) {
	flags.StringVar(&options.Host, "host", "", "the one host in ghost.json to act on, in place of every host not marked manual")
	flags.DurationVar(&options.Timeout, "timeout", timeout, "timeout for remote operations")
}

// noArguments refuses arguments to a command that takes none.
func noArguments(line commandLine) error {
	if len(line.arguments) != 0 {
		return exit.Usage(fmt.Errorf("unexpected argument %q", line.arguments[0]))
	}
	return nil
}

// subcommandOf returns the first argument, which says what a command such as
// ghost keys is to do, and the arguments after it.
func subcommandOf(line commandLine) (string, []string) {
	if len(line.arguments) == 0 {
		return "", nil
	}
	return line.arguments[0], line.arguments[1:]
}

// hostArgument returns the host options with the host an argument names in
// place of --host.
func hostArgument(line commandLine) (hosts.Options, error) {
	options := line.hosts
	if len(line.arguments) > 1 {
		return options, exit.Usage(fmt.Errorf("unexpected argument %q", line.arguments[1]))
	}
	if len(line.arguments) == 0 {
		return options, nil
	}
	host := line.arguments[0]
	if options.Host != "" && options.Host != host {
		return options, exit.Usage(fmt.Errorf("host named twice: %q and --host %q", host, options.Host))
	}
	options.Host = host
	return options, nil
}
