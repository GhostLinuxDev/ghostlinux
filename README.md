# Ghost Linux

_Reducing Linux to a well-debugged set of device drivers._

Ghost Linux is a small Linux server distribution. It minimises attack surface by taking almost everything out of Linux; there is no userland shell, no package manager, no systemd, and no ssh. The kernel is built with only the options a virtual server needs, listed in <a href="https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config">kernel.config</a>.

This reduced attack surface makes Ghost Linux more secure by default. See how Ghost Linux compares to Ubuntu and Debian for recent <a href="https://ghostlinux.dev/blog/recent-linux-cves">Linux CVEs</a>.

## What it does

Ghost Linux pairs a cut-down kernel with three GoHost processes. A small supervisor runs as PID 1. An unprivileged manager handles deployments and signed system updates, and a separate proxy serves web traffic.

Apps are run with a read-only file-system, 10 seconds of access to load their secrets, and from then on do nothing but serve web requests. Logs are assumed to be sent off the box to be processed and aggregated across nodes. The usual processes like systemd, journald and sshd are removed, as there is no access to the server except via the upgrade/deploy route.

All this means load is drastically reduced and a typical Go service can happily live on a very small server with little memory. The distribution image is 32MB. Idle on a 512MB DigitalOcean Droplet with a small Go app and the metrics agent, CPU usage is under 1% and memory usage is around 50MB, about a quarter of the 200MB a stock Ubuntu Droplet uses.

## Linux Kernel

You can see the kernel options which Ghost enables, with the reason for each, in [`src/build/kernel.config`](src/build/kernel.config).

## GoHost

The [GoHost supervisor](gohost/README.md) starts the manager, proxy, app and services under separate users. The manager checks new releases and rolls back if an app fails to start. It downloads signed system upgrades for PID 1 to verify and install. The ghost CLI talks to the manager on port 44678 over mutual TLS, authenticated with your deploy keys. The port spells "ghost" on a phone keypad.

![GoHost node architecture. The manager asks PID 1 to activate an app by ID. PID 1 sends the route to the proxy, which forwards web requests to the active app.](docs/architecture/overview.svg)

Public HTTPS requires a DNS hostname. In `ghost.json`, `address` tells the CLI how to reach the management API. If it contains an IP address, set `https` to the public hostname. If it contains a DNS name, `https` defaults to that name.

By default a node has two ports open: 443, where your app is served over HTTPS, and 44678, for ghost. Let's Encrypt checks your hostname on port 443, so port 80 stays closed. If your site has old `http://` links, set `"redirect_port_80": true` on the host in `ghost.json` and run `ghost enrol` to open port 80 and redirect it to HTTPS. On a hostname, GoHost adds an HSTS header to your app's responses, telling browsers to use HTTPS for a year, unless your app sends its own.

To let only some addresses reach port 44678, list them on the host in `ghost.json` with `"deploy_from": ["203.0.113.7", "198.51.100.0/24"]` and run `ghost enrol`. The node resets a connection from any other address before its TLS handshake, so a scanner learns nothing about what listens there. The node refuses a list that leaves out the address you enrol from, so you can't lock yourself out by mistake; `ghost enrol --force` sends it anyway. A change to the list takes effect when the node next restarts, as other settings do.

If you need to reach a node from an address the list leaves out, run `ghost unlock --host <host>`. It sends the node one UDP packet on port 44678, signed with your deploy key, and the node lets your address in for 10 minutes, or as long as `--for` says, up to 30 minutes. The node never answers the packet, and checks that its key may deploy the node's app, that it was made in the last two minutes, and that it hasn't seen it before. Your address still needs a deploy key to get past the TLS handshake, so an unlock only lets you try. Add the address to `deploy_from` and run `ghost enrol` to keep it.

## Ghost command line app

The ghost command allows you to deploy apps from a local checkout and upgrade nodes to the latest releases (though upgrades happen automatically in the background). It secures deploys with keys generated locally that stay on your device: a deploy key, which can have a passphrase, and a root key sealed with a passphrase, which signs the list of deploy keys your nodes trust. Without these keys, nobody can talk to your nodes.

### Install

Install it with Go, using the module path in lowercase, as `go.mod` has it:

```sh
go install github.com/ghostlinuxdev/ghostlinux/ghost@latest
```

### Claim

```ghost enrol --host <name>```

Claims a new node, using the claim code shown on its console, and installs your chain of public keys so the node recognises you in future for deploys and updates. There is no separate `ghost claim` command: `ghost enrol` claims a new node and renews the certificate of one already claimed.


### Deploy

To run locally, use your normal build tools for your app (e.g. `go run .` or `cargo`). Add a `ghost-build` target to your Makefile, which must write a static Linux executable to `bin/app`, and a `ghost.json` file with settings such as the deployment targets (one node or several).

```ghost build```

Prepares your app for deployment and signs its release manifest.

```ghost deploy```

Uploads a signed release, and gohost will attempt to boot it and roll back on failure.

```ghost status```

Tells you what your node is doing and which release it is running. Again, this is secured with your local private keys.

Deploys from CI with a signed and limited release key are planned but not yet done.

### Data Volumes

A release is read-only, so an app that needs to write files should use a DO volume for permanent storage. Attach a volume to the node at your host, formatted as ext4, which is DigitalOcean's default. Then name it under the host in your app's `ghost.json`, by the name your host shows for it:

```"hosts": {"production": {"address": "203.0.113.10:44678", "https": "app.example.com", "volume": "volume-data"}}```

GoHost mounts the volume and your app finds it at `/data`, writable and owned by the app. What the app writes there survives deploys, restarts and Linux upgrades. GoHost finds a volume by the serial number of its disk, which DigitalOcean sets to the volume's name.

### Linux Upgrades

The server updates itself (kernel + supervisor) from updates.ghostlinux.dev, using the signed releases built on GitHub. It checks for a new release daily and installs it in the node's update window, weekly or daily. The deployed app is unaffected, and if the app does not start again on the new release, the node falls back to the one it had. So your server will never be very out of date, and because of the small footprint, checked releases and automatic fallback, Linux upgrades are frequent and low risk.

If you wish you can force an upgrade locally with this command:

```ghost upgrade```

### Release process

This section is for the project's own releases of the kernel and GoHost, which nodes upgrade to. A release is named by its month and its number in it, such as 2026.12.9, and tagged with an `r`, as `r2026.12.9`. From 2027 the number has two digits, as in 2027.01.01, so that releases sort in order by name. Nodes older than 2026.12.11 cannot read those names, so upgrade them to 2026.12.11 first. The `v` tags are ghost's own, for `go install`, and build no image.

1. Run the checks on `main`: `make image` and `make check-deploy`, and the others the change calls for, such as `make check-upgrade`.
2. Tag the commit and push the tag with `main`. The push starts CI's `release-hashes` workflow, which builds the release's files at the tag and records their SHA-256.

   ```
   git tag -s r2026.12.9 -m "Release 2026.12.9"
   git push origin main r2026.12.9
   ```

   If the commit also gets a new `v` tag, make both tags before pushing and push them together. Go stamps `ghost` with a version from the newest `v` tag, so a `v` tag added after CI has built gives `ghost` a different hash here, and the next step fails. If that happens, build the tag again with `gh workflow run release-hashes.yml --ref r2026.12.9` and wait for it to finish.

   ```
   git tag -s v0.3.0 -m "ghost v0.3.0"
   git tag -s r2026.12.9 -m "Release 2026.12.9"
   git push --atomic origin main v0.3.0 r2026.12.9
   ```

3. Once CI has built it, verify it in a checkout with no changes to tracked files. The tag must be signed by a key your git trusts, and its commit must be on `main` on GitHub. If a commit since the last signed release is not signed by a key your git trusts, `ghost` lists it and asks before going on. This then builds the release here with `make release-hashes`, checking out the tag and returning afterwards, checks that its files are the ones CI built, and signs their manifest with the deploy key. The oldest ghost that can upgrade nodes to it is the newest `v` tag before it, or the one `--ghost` names.

   ```ghost release verify 2026.12.9```

4. Publish it. This attaches the files and the signed manifest to the tag's release on GitHub, then points the testing channel at it, or the channel `--channel` names.

   ```ghost release publish 2026.12.9```

5. Once nodes on testing run it well, point stable at it. Pointing a channel at an older release pulls back a bad one that nodes have staged and not yet installed.

   ```ghost release promote stable 2026.12.9```

Nodes on a channel find its release within a day and install it in their update window. `ghost upgrade --release 2026.12.9` sends it to a node sooner.

A release holds the image with no keys, `gohost-linux-<version>.img`, and its boot file `initramfs-node.cpio.gz`. A new node booted from it shows a claim code on its console and is claimed with `ghost enrol`. `make image` also builds a private image, `gohost-linux-<version>-keys.img`, which carries the signed key list `NODE_LIST` names, so that its nodes trust your roots at boot. It is for your own nodes and `make start-image` and the checks, and is never released: `make release-hashes` builds with no key list, so run `make image` again after it before running the checks.

A build at exactly an `r` tag, with no changes to tracked files, stamps GoHost with the tag, as a release's build here and in CI does. A node booted from that release's image then knows which release it runs, and never takes an older one from its channel. Any other build is unstamped, and its node takes whatever release its channel names.

## Requirements

The build and test tools are written in Go, apart from the kernel and image build script `src/build/build-kernel.sh`, which runs in Docker.

- Go 1.27.5 or newer.
- Docker, able to run linux/amd64 containers. On an Apple Silicon Mac, turn on Rosetta in Docker Desktop's settings to speed up the kernel build.
- QEMU, for `qemu-system-x86_64`, to run the image and the checks.
- git, make, nc and shasum.
- A deploy key, from `ghost init --keys`, before `make image`.
- Rust is used for the small demo rust app but not required for anything else.

Start Docker, then run `make build` from the project root.

### Local HTTPS with QEMU

After `make image`, run `make start-image`. Use `"address": "127.0.0.1:44678"` and `"https": "app.localhost"` for the local node in `ghost.json`, then enrol and deploy as usual. QEMU uses a separate disk copy with a test certificate. To check the app without changing DNS or your system trust store, run

```sh
curl --cacert output/qemu/web.crt --resolve app.localhost:8443:127.0.0.1 https://app.localhost:8443/
```

Run `make stop-image` when finished.

## AI Usage

This project has used LLMs, primarily Claude. AI contributions are welcome as long as the contributor understands and can explain the changes coherently. Long floods of text generated by LLMs in issues or PRs are not welcome and should usually be avoided.

## Authentication and Keys

Operator keys live in `~/.config/ghost/`, outside the checkout. The release image carries no keys, and the private `-keys` image carries public keys only.