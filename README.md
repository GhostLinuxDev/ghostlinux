# Ghost Linux

_Reducing Linux to a well-debugged set of device drivers._

Ghost Linux is a locked-down Linux distribution that runs your web app on a virtual server from a 32 MB image. You deploy a static Linux executable with the `ghost` CLI. The image contains a [small kernel](src/build/kernel.config) and GoHost, with no shell, SSH server, package manager or systemd.

## GoHost

[GoHost](gohost/README.md) starts your app, serves HTTPS and installs signed system updates. During a deploy, the current app keeps serving requests until the new one passes its health check.

![GoHost node architecture. The manager asks PID 1 to activate an app by ID. PID 1 sends the route to the proxy, which forwards web requests to the active app.](docs/architecture/overview.svg)

## Deploy

Install the CLI with Go.

```sh
go install github.com/ghostlinuxdev/ghostlinux/ghost@latest
```

Boot a [release image](https://github.com/GhostLinuxDev/ghostlinux/releases) and point your domain at the server. Run the following commands from your app's directory.

### 1. Set up your host config

Create your keys, then add a host named `production` to the generated [`secrets/ghost.json`](ghost/README.md#configure-the-host).

```sh
ghost init --keys
ghost root new
```

### 2. Claim your node

Replace `CLAIM_CODE` with the code shown on the server's console.

```sh
ghost enrol --host production --code CLAIM_CODE
```

### 3. Deploy

Deploy your app, then visit your site over HTTPS.

```sh
ghost deploy production
```

The [first deploy guide](ghost/README.md#first-deploy) covers keys, app setup and health checks.

## Try it locally

Install the [build tools](CONTRIBUTING.md#requirements) and start Docker. From the repository root, boot a disposable node in QEMU and test a deploy with one command.

```sh
make check-local
```
