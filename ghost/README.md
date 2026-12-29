# The ghost CLI

Use `ghost` from your app's directory to deploy releases and manage nodes. Run `ghost help` for commands or `ghost <command> --help` for options.

## First deploy

Boot a virtual server from a [Ghost Linux release image](https://github.com/GhostLinuxDev/ghostlinux/releases). Use the `gohost-linux-<version>.img` file. Point a DNS name at the server and keep its console open for the claim code.

Install the CLI with Go and run the following commands in your app's directory if this is your first setup.

```sh
go install github.com/ghostlinuxdev/ghostlinux/ghost@latest
ghost init --keys
ghost root new
```

`ghost init --keys` creates `secrets/ghost.json` and a deploy key. `ghost root new` creates a passphrase-protected root key and signs the list of trusted keys. Operator keys live under `~/.config/ghost/` by default. Back up the sealed root key offline. If you already have keys, run just `ghost init` for a new app.

### Remember a deploy passphrase (macOS only)

Run `ghost passphrase` first if the deploy key is still unencrypted. From the app directory, use either command as needed.

```sh
ghost passphrase --remember
ghost passphrase --forget
```

`--remember` verifies the current deploy passphrase and saves it in macOS Keychain.
`--forget` deletes the saved copy without changing the encrypted key. Changing or
removing the passphrase also clears the old entry on this Mac. Run `--remember`
again after a change. Each entry belongs to one encrypted deploy key file, so
identical copies share it. Ghost never stores root passphrases in Keychain.

Ghost tries `GHOST_PASSPHRASE` first, then Keychain, then the terminal. An
incorrect environment value fails immediately. Set `GHOST_NO_KEYCHAIN=1` to
skip all Keychain access, including cleanup.

Ghost uses `/usr/bin/security`. Other processes running as your macOS user may
be able to retrieve the saved passphrase through that tool while Keychain is
unlocked. macOS controls access prompts. Saving or reading a passphrase doesn't
guarantee a password or Touch ID challenge.

### Prepare the app

- Add `secrets/` and `bin/` to your app's `.gitignore`.
- Make the app listen for HTTP on `127.0.0.1` at the port in `PORT`. Return a 2xx response on `/health` when ready, or set a different health path in the configuration.
- If you already have a Makefile, add a [`ghost-build` target](../apps/canary/Makefile) that writes a static Linux amd64 executable to `bin/app`. Otherwise, `ghost init` creates a Makefile for a Go app.
- Commit your changes before deploying. Run `ghost build` to test the build and sign the release without uploading it.

### Configure the host

Edit the generated `secrets/ghost.json`. Keep your app's name and replace the example hostname with your own.

```json
{
  "schema": 1,
  "name": "myapp",
  "health": { "path": "/health", "timeout": "15s" },
  "hosts": {
    "production": { "address": "app.example.com:44678" }
  }
}
```

### Enrol and deploy

Replace `CLAIM_CODE` with the code from the node's console.

```sh
ghost enrol --host production --code CLAIM_CODE
ghost deploy production
ghost status --host production
```

Visit your HTTPS site. The manager switches traffic once the new app passes its health check. For later releases, run `ghost deploy production`. Without a host name, `ghost deploy` deploys to every host that isn't marked manual.

Run `ghost enrol --host production` without the code to renew the node's certificate or send new host settings.

## HTTPS and deploy access

The proxy serves HTTPS on port 443. The manager listens on port 44678. If `address` contains an IP address, set `"https": "app.example.com"` on the same host. Otherwise HTTPS defaults to the DNS name in `address`.

Let's Encrypt checks the hostname on port 443. To redirect old HTTP links to HTTPS, set `"redirect_port_80": true` and enrol again. GoHost adds a one-year HSTS header unless the app supplies its own.

To restrict management access, add `"deploy_from": ["203.0.113.7", "198.51.100.0/24"]` to the host, substituting your own addresses. Enrol again and restart the node. Enrolment rejects a list that excludes your current address unless you use `--force`.

From a new address, `ghost unlock --host production` sends a signed UDP packet to port 44678. It allows your address for ten minutes, or up to 30 minutes with `--for`. You still need a deploy key. To keep access, add the address to `deploy_from` and enrol again.

## Data volumes

Apps have a read-only filesystem. For persistent writes, attach an ext4 volume and set `"volume": "volume-data"` on the host in `secrets/ghost.json`. Use the disk's serial number, which DigitalOcean sets to the volume name. GoHost mounts it at `/data` for the app. Its contents survive deploys, restarts and system upgrades.

## Linux upgrades

The manager checks for signed system releases at boot and ten minutes before each daily or weekly update window. For example, with `"update_window": "daily 07:00"` it checks at 06:50 UTC and can restart from 07:00 until 09:00 UTC. If the check or download fails, it retries every five minutes while the window is open. `ghost status` reports the result of the last check.

The manager installs releases only during the window. If the app fails to start after an upgrade, the node falls back to the previous kernel and GoHost. Run `ghost upgrade --host production` to start an upgrade yourself.
