package app

import "fmt"

// ghost help
// Prints what each command does.
func runHelp() error {
	fmt.Println(usage)
	return nil
}

// usage is ghost's help.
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
