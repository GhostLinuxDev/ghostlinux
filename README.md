# Ghost Linux

_Reducing Linux to a well-debugged set of device drivers._

Ghost Linux is a Linux distribution designed for running Go servers with a minimal footprint.

## Description

There is one small PID 1 supervisor process written in Go (GoHost) which handles logging, networking and an update listener. This supervises an unprivileged app and one or more services (like the DigitalOcean metrics agent included here). The host updates itself and the distribution with releases it is sent, and will soon fetch them in the background from a distribution update server, hosted on GitHub, on a weekly schedule.

The usual processes like sshd and systemd are removed and replaced with a much smaller footprint which only does what is necessary for updates and deploys using off-device keys.

The distribution image is 32MB. Idle on a 512MB DigitalOcean Droplet with a small Go app and the metrics agent, CPU usage is under 1% and memory usage is around 50MB, about a quarter of the 200MB a stock Ubuntu Droplet uses.

You can see the kernel options which Ghost enables, with the reason for each, in [`src/build/kernel.config`](src/build/kernel.config).

## Ghost command line app

The ghost command allows builds of simple apps, and deploys to multiple hosts, with version rollback and health checks. The supervisor on the host, GoHost, takes care of receiving signed updates and launching the new Go app instances. It provides the following commands:

- `init`: Create app configuration and optionally generate a deploy key.
- `passphrase`: Set, change or remove the passphrase on the deploy key.
- `credentials`: Create the ingress certificates, if missing.
- `enrol`: Sign a certificate for a host's own key, or renew it. It needs `--host`.
- `run`: Run an app locally for testing with a local config file.
- `build`: Build the Linux app and sign its release manifest.
- `deploy`: Upload a signed release and activate it on GoHost.
- `rollback`: Activate an earlier release on GoHost.
- `status`: Show the running release, rollback history, activation state, and where the local build is.
- `remove`: Stop a background service on GoHost and delete its releases. It needs `--host`.
- `upgrade`: Replace the kernel and GoHost together on each host in turn, which restarts once. It sends the release the hosts' channel names, `--release <version>` another, and `--local` what `make image` built.
- `restart`: Restart each host in turn, and say how long each took to come back.

`deploy`, `rollback`, `status`, `upgrade` and `restart` act on every host in `ghost.json` that is not marked `"manual": true`, in name order, and stop at the first host to fail. `--host` names one host, which may be a manual one. With `--json` they print a list with one entry for each host, and `deploy`, `rollback` and `status` print that host's status alone when given `--host`.

Install it with Go, using the module path in lowercase, as `go.mod` has it:

```sh
go install github.com/ghostlinuxdev/ghostlinux/ghost@latest
```

From a checkout, `make ghost` builds it with the pinned toolchain.

## AI Usage

This project uses LLMs for code generation. AI contributions are welcome, as long as the contributor fully understands and is willing to explain the changes proposed and make fixes to them. Long sections of generated LLM prose are unecessary and should be avoided.

## Updates

A node takes a new kernel or GoHost without a new image, so it keeps its key, settings and releases. `ghost upgrade`, run from the app's folder, sends the kernel and boot file together to each host in turn, with their signed manifest: the release the hosts' channel names, or with `--release <version>` another, both from GitHub. `ghost upgrade --local` sends the pair `make image` built, as a local build signed with the deploy key, and `--kernel` or `--initramfs` sends another file in place of either. A node takes a local build whatever it runs, and the next release replaces it. The node boots the new pair once, through GRUB, and keeps it only if GoHost comes up and its deploy API starts; otherwise the next boot runs the pair it had. `ghost upgrade` stops at the first host that fails, and `ghost restart` restarts each host in turn. A new image is only needed for a change to GRUB's boot code or the disk layout.

Soon nodes will instead fetch signed releases of the kernel and GoHost from an update server on GitHub, on a weekly schedule, and install them in a window of their own. A release holds both, and a node boots them together, so it restarts once a release and falls back to both old files if the release does not come up. Nodes made from a release image will take only whole releases. Pushes of one file at a time stay for local nodes, made with `make image`, so a change to GoHost or the kernel can be tried in minutes.

## Deploys

`ghost build` runs `make ghost-build` in the app's folder, which must write a static Linux executable for x86-64 to `bin/app` in whatever language the app is written, and signs its release manifest with the deploy key. `ghost deploy` uploads it to each host in turn, where GoHost checks the signature, starts the release beside the running one, and switches traffic to it only once it answers `GET /health`, with no reboot. A node keeps the active release and the previous one: `ghost rollback` switches back, and GoHost does so itself if a new release exits three times in its first minute. A background service, with `"kind": "service"` in its `ghost.json`, deploys the same way, and `ghost remove` deletes it. `ghost deploy` tags the commit it built from as `<app>_r<n>`. See [Nodes](#nodes) to enrol a new node first.

## Building

The build and test tools are written in Go, apart from the kernel and image build script `src/build/build-kernel.sh`, which runs in Docker.

### Requirements

- Go 1.21 or newer. The build fetches the version `go.mod` names, currently 1.27.4.
- Docker, able to run linux/amd64 containers. On an Apple Silicon Mac, turn on Rosetta in Docker Desktop's settings to speed up the kernel build.
- QEMU, for `qemu-system-x86_64`, to run the image and the checks.
- git, make, nc and shasum.
- A deploy key, from `ghost init --keys`, before `make image`.

Start Docker, then run `make build` from the project root.

## Make commands

The make targets available are as follows:

- `make ghost` builds the `ghost` command line tool for this machine and installs it in Go's bin folder.
- `make build` builds GoHost, the canary app, the kernel and both initramfs files.
- `make image` does `make build`, then packs everything into the disk image every node boots, `images/gohost-linux-<version>.img`.
- `make start-image` boots a copy of the disk image in QEMU in the background, as a node you can enrol and deploy to, for testing.
- `make stop-image` shuts down the test node from `make start-image`.
- `make release-hashes` builds the image and `ghost` for each platform, and prints the SHA-256 of each release file.
- `make upgrade-kernel` moves the pinned Linux release to the latest stable one once it builds and boots. `DRY_RUN=1` only shows the versions.

For more on each command, see [Make commands in detail](#make-commands-in-detail) below.

## GoHost

GoHost is the node's PID 1, and the only process the image starts. It brings up the network by DHCP, serves HTTPS and passes requests to the app on a loopback port, runs the app and any services, and prints their events on the console. Everything else it does arrives over its deploy API, on port 44678, which accepts only requests signed with a deploy key the image trusts:

- Reboot - `ghost restart` restarts the node, and GoHost stops the app and unmounts the disk first.
- App deploys - `ghost deploy` and `ghost rollback` change the app or a service without a reboot.
- Upgrades - `ghost upgrade` boots a new kernel and GoHost together, once, and keeps them only if they come up.

An app must send its response headers within 10 seconds of GoHost passing it a request, or the client gets a `502`: the app's handler may still be running, so it should watch the request's context. Once the headers are sent the response may take up to 10 minutes, and a client has 5 minutes to send a request.

This allows the distribution to drop SSH and other ways into the Droplet, and run the app in a read-only filesystem of its own.

## Authentication and Keys

Operator keys live in `~/.config/ghost/`, outside the checkout. Images carry public keys only.

- **Deploy key** (`deploy/key`): one Ed25519 key that signs releases, deploys, upgrades and restarts, and identifies `ghost` to a node. An image carries the signed key list in `NODE_LIST`, by default the project's `keys/operator.json` in the checkout, and a node built with it trusts the keys in that list. `ghost root new` makes an operator's own list in `~/.config/ghost/keys/operator.json`: copy it to `keys/operator.json`, or set `NODE_LIST` to it, after changing it. `ghost init --keys` makes it, and `ghost passphrase` seals it; `GHOST_PASSPHRASE` gives the passphrase to unattended runs.
- **Node key:** each node makes its own at first boot and keeps it on its disk. It never leaves the node.
- **Node certificates:** `ghost enrol` signs a node's certificate for its key with the deploy key, after you check the key's fingerprint against the node's console. The certificate lasts 365 days, and `ghost deploy` renews it. `ghost` checks nodes against the deploy keys in the key list that may enrol, and a node serves HTTPS for an IP address with its certificate.
- **Ingress certificates** (`ingress/` and `host/`): `ghost credentials` makes an ingress CA and a client certificate for the ingress proxy, which app nodes require. They last 730 days.
- **Log keys** are kept with each app, as `LOGD_KEY` in its `secrets/gohost.env`. [Below](#nodes).
- **Let's Encrypt** keys are made on the node and stay in its certificate cache.

Releases of the kernel and GoHost will be signed by maintainer keys under a project root, kept apart from operators' deploy keys.

## Nodes

A node keeps its key, its settings and its app's releases on the boot disk, and a new node has none of them. Give it a host entry in the app's `secrets/ghost.json`:

```json
"hosts": {
  "test": {"address": "203.0.113.10:44678", "name": "ghost-test", "debug": true}
}
```

Then, from the app's folder, run `ghost enrol`, which checks the node's key against its console, signs its certificate and sends the settings, and `ghost deploy`. A node answers nothing on port 443 until it is enrolled, then `503` until the first deploy. GoHost checks each new release on `GET /health` before switching to it without a reboot, and keeps the previous one for `ghost rollback`. The app runs as UID and GID 65534, sees its release read-only at `/app`, and listens on the loopback port GoHost passes in `PORT`. Rebuilding a Droplet replaces its disk, so enrol and deploy again.

```text
boot disk (ext4, label GOHOST)
  boot/              kernel, initramfs, GRUB
  identity/          the node's key and certificate
  node.json          the node's settings, from ghost enrol
  selection          current release, then the previous release
  releases/
    <sha256>/app, manifest.json, manifest.sig
  gohost/tls/        Let's Encrypt cache, on a node that serves a hostname
```

At its first boot, a node grows the boot disk's partition and filesystem into the rest of its disk, up to 2 GiB, so that a Droplet's disk has room for releases and services. `ghost status` shows the space free and what each part uses.

Attached volumes are kept for app data and never hold releases. A node with `"debug": true` prints the ext4 UUIDs and labels it finds.

GoHost prints its events, for boots, app starts and exits, crash loops and deploys, on the console. GoHost's own settings for an app's nodes go in `secrets/gohost.env` in the app's folder, beside the app's own settings and secrets in `secrets/app.env`, both as `NAME=value` lines with mode `0600`. `ghost deploy` sends `app.env` to the app. `ghost enrol` sends `gohost.env` to each node, and `ghost deploy` never sends it, so the app cannot read it:

```text
LOGD_URL=https://logs.example.com
LOGD_KEY=...
```

With them, GoHost also posts its events as JSON to `<LOGD_URL>/events`, with `LOGD_KEY` as a bearer key, a send key for the source `<app>.gohost`, and for a private CA `~/.config/ghost/host/log-ca.pem`. A host entry's `log_url` replaces `LOGD_URL` for that host, and a `manual` host takes no URL from the file. A node cannot always reach its own public address, so on the node that runs the log app set its host entry's `log_url` to `http://127.0.0.1`: GoHost then passes requests from the node itself on port 80 to the app, and still redirects every other request. A node takes new settings when it next restarts.

When the VM's power button is pressed, GoHost stops restarting the app, sends it SIGTERM, waits up to five seconds, kills it if it must, syncs the disk and powers off.

## DigitalOcean

Upload the image as a custom image with **Other** as its distribution. The distribution will run comfortably on the smallest size of Droplet with plenty of headroom.

A single node can serve public HTTPS for its app. In a fleet, each node runs one app: an ingress node runs an ingress proxy, which shares requests between app nodes over mTLS with the client certificate from `ghost credentials`, and each app node checks it with its own certificate.

A node serves HTTPS for the address in its host entry, with a certificate `ghost enrol` signs with the deploy key. No browser or `curl` knows that key, so `ghost status` is what checks it; test the app with `curl --insecure https://203.0.113.10/`. For a hostname, set `"https": "www.example.com"` in the host entry and run `ghost enrol`, point the hostname's A record at the Droplet, remove any stale AAAA record, and open the site: Let's Encrypt issues the certificate over port 443, and GoHost caches it on the boot disk. Port 80 only redirects to HTTPS. GoHost filters no inbound traffic, so an app must listen on loopback only.

To debug, set `"debug": true` in the host entry before `ghost enrol`: the node prints its address, the app's output, and its certificate and HTTPS activity on the console. DigitalOcean's Recovery Console shows GRUB, the kernel, DHCP and GoHost. `nc -4 -vz -G 5 www.example.com 443` tests whether port 443 is reachable.

To try a change to GoHost on the test Droplet, run `make image` and [`make check-deploy`](#make-check-deploy), then `ghost upgrade --local --host test` from `apps/canary/`, which sends both and waits for the node to come back. A pair that does not come up falls back to the one the Droplet had. The canary follows the testing channel, so its next update window brings it back to the channel's release. Rebuild the Droplet from the image only for a change to GRUB's boot code or the disk layout.


## Make Commands in detail

### make ghost

Builds `ghost` for this machine and installs it in Go's bin folder, with Go's output in `output/log/ghost.log`. From an app's folder, `ghost init` creates `secrets/ghost.json`, and a `Makefile` whose `ghost-build` target builds a Go app if the folder has none. `ghost init --keys` also makes the deploy key in `~/.config/ghost/deploy/`. `ghost build` writes the app's Linux binary and signed manifest under `bin/`, or an unsigned one with `--no-sign`.

### make build

Go cross-compiles GoHost from `gohost/` and the canary app from `apps/canary/` as static Linux x86-64 binaries; `make build-app` builds just the app. A Docker builder downloads the Linux release pinned in the Makefile, checks its SHA-256, and compiles the kernel. The build gives `src/build/kernel.config` to Linux's `allnoconfig`, so only the options named there, each with its reason, are turned on. The kernel works out the rest, and the build stops before compiling if the result differs from `src/build/kernel.expected`, printing the difference and the command that accepts it. The kernel is reused until the release, the compiler or those files change, so later builds only repack the initramfs. `output/log/kernel-option-lines.log` estimates how many source lines each option builds.

It produces `output/bzImage` and two initramfs files: `initramfs.cpio.gz`, with the canary app, for `make check`, and `initramfs-node.cpio.gz`, for the image, with no app and the signed key list in `NODE_LIST`, by default `keys/operator.json`. Both carry Debian's CA bundle for outbound TLS. The build files are in `src/build/`, the checks in `src/tests/`, `ghost` in `ghost/` and the shared libraries in `src/lib/`. Outputs go in `output/` and logs in `output/log/`, which Git ignores.

### make image

Runs `make build`, then packs the kernel, the node initramfs and GRUB into a 32 MiB raw disk, `images/gohost-linux-<version>.img`, with a `.sha256` file beside it. The disk has an MBR partition table, one ext4 partition labelled `GOHOST`, and GRUB for legacy BIOS. It holds the boot files and room for one app release. At its first boot a node grows the disk to fill its own, up to 2 GiB, for up to three app releases: the active one, the previous one and a candidate during a deploy. Background services keep two releases each in the room left. A node takes its IPv4 address by DHCP. The image holds no app and no settings, so one image serves every node and can be replaced at any time: `ghost enrol` and `ghost deploy` make it a [node](#nodes). The full output goes to `output/log/gohost-image.log`, and the command prints only the result, or the end of the log if it fails.

### make start-image

Boots a copy of the image, `output/node-image.img`, in QEMU in the background, with two CPUs (`QEMU_CPUS`). The copy is made again, as a new node, whenever `make image` has built a newer image. It forwards HTTPS to https://127.0.0.1:8443/ and the deploy API to 127.0.0.1:44678, and writes the console to `output/log/qemu-image.log`. Enrol it and deploy to it as to any [node](#nodes). `QEMU_FORWARDS` takes QEMU `guestfwd` rules, separated by commas, to let the node reach services on the Mac, and `IMAGE_NAME` with the `IMAGE_*_PORT` settings runs a second node beside the first.

### make stop-image

Presses the node's power button through QEMU's monitor. GoHost stops the app and powers off, and if it has not within 15 seconds, the command stops QEMU.

### make release-hashes

Builds the image, and `ghost` for darwin/arm64 and linux/amd64, into `output/release/`, and prints the SHA-256 of each file a release holds, also saved in `output/log/release-hashes.log`. The same commit and `NODE_LIST` give the same hashes on any machine. Go builds use the toolchain in `go.mod`, the build containers come from a Debian image pinned by digest with packages from one day's snapshot of the archive, and every file in the image takes the time of the last commit. Move `DEBIAN_SNAPSHOT` in `src/build/Dockerfile` forward to take package updates, such as a new CA bundle.

### make upgrade-kernel

Finds the latest stable Linux release on kernel.org, checks it against kernel.org's SHA-256, builds it and runs `make check` and `make check-dhcp`. Only when both pass does it move the pins in the Makefile and remove the old tarball. `DRY_RUN=1` only shows the pinned and latest versions. To try a release without moving the pins, set `LINUX_VERSION` and `LINUX_SHA256` on `make build`, then run the two checks. The checksum for `linux-<version>.tar.xz` is in the [kernel.org release directory](https://cdn.kernel.org/pub/linux/kernel/).

## Make Tests

- `make check` and `make check-dhcp` boot the canary app with a fixed address and with DHCP, and check that it answers over HTTP.
- `make check-deploy` runs a copy of the image through enrolment, deploys, a background service, a restart and a clean power off.
- `make check-upgrade`, `make check-recovery` and `make check-claim` each add one group of checks to `make check-deploy`, for one kind of change.
- `make check-deploy-extended` runs every group, for a large change.
- `make check-nodes` boots two copies of the image as app nodes, to check node settings.
- `make check-reproducible` builds everything twice, the second time from nothing, and fails if any hash differs.

### make check and make check-dhcp

Boot the kernel with `output/initramfs.cpio.gz` and no disk, so GoHost runs the canary app built into it, as UID and GID 65534, and starts it again two seconds after any exit. `make check` gives the guest a fixed address, and `make check-dhcp` checks that DHCP gave it `10.0.2.15/24`. Each waits up to 30 seconds for the app to start, checks the UID and GID it logs, requests `/info` over HTTP on 127.0.0.1:18081 for the app's identity JSON, and fails if the app exits in the next five seconds. Run them one at a time, since they share `CHECK_HTTP_PORT`.

### make check-deploy

Boots a copy of the image in QEMU on free ports, so the image is unchanged and a node from `make start-image` can keep running. It builds `ghost` and releases from a copy of `apps/canary/`, with the deploy key and key list the image was built with, and checks each feature once, requesting the app over HTTPS after each step: a new node with no settings until `ghost enrol`, and `503` until the first deploy; deploys, keeping the active and previous releases; the private address; a background service; the proxy's confinement; changed settings; `ghost restart` through the new grub.cfg, keeping everything; and a clean power off. It takes a minute or two. Output goes to `output/log/check-deploy.log`, and each boot's console to `output/log/check-deploy-boot1.log` onwards. If the deploy key has a passphrase, put it in `GHOST_PASSPHRASE` in `.env`.

### make check-upgrade, check-recovery and check-claim

Each runs `make check-deploy` with one group of checks added, through `-check`, so a change is checked by the group it touches:

- `make check-upgrade`, for a change to boot, GRUB, the system upload or the update client: an upgrade of the kernel and GoHost together with `ghost upgrade --local` and one restart, and upgrades from a local release feed and its refusals, including a release that cannot boot and is rolled back.
- `make check-recovery`, for a change to activation or uploads: a rejected release and service release, rollback and pruning, a crashing release, recovery from a bad boot by rollback and by deploy, interrupted uploads, a power cut, and a crash during a slow health check. The upload cases need a deploy key with no passphrase, and the crash and slow cases use `crashAfter` and `startDelay` in `apps/canary/main.go`.
- `make check-claim`, for a change to claiming or enrolment: boots the unclaimed image and claims it with the code on its console. It runs alone, without the essential checks.

### make check-deploy-extended

Runs the essential checks and every group, for a large change such as to activation, uploads or boot.

### make check-nodes

Boots two copies of the image and makes them app nodes behind an ingress proxy, with `"ingress": true` and `ghost enrol` alone. It checks that they refuse a client with no certificate and answer `503` to the ingress certificate until the first deploy, that one `ghost deploy` reaches both, each answering under its own name, and that one keeps serving while the other restarts with its settings and release. It needs the ingress certificates from `ghost credentials`, which it presents as a proxy would, and checks the nodes' certificates against the deploy key. Output goes to `output/log/check-nodes.log`, and each node's console to `output/log/check-nodes-<name>-boot<n>.log`. It does not cover Let's Encrypt.

### make check-reproducible

Runs `make release-hashes`, removes every cached output, the kernel included, runs it again with an empty Go cache, and fails if any hash differs. The second kernel build makes it slow. Its log is `output/log/check-reproducible.log`. Don't commit while it runs: `ghost` records the commit it was built from.
