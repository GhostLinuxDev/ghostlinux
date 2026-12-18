# do-agent

[do-agent](https://github.com/digitalocean/do-agent) is DigitalOcean's metrics agent. It reads the node's CPU, memory, disk and network use and reports them to DigitalOcean, which shows them in the Droplet's graphs and can alert on them. A node has no shell to run `top` in, so this is how you see what it is using.

This folder holds no source of its own. Its `Makefile` downloads a pinned release of the agent's source, checks its SHA-256 and builds it as a static Linux executable.

## How it runs

It runs as a background service beside the node's app. GoHost starts it as a user of its own, with an empty environment, in a mount namespace of its own, sharing the host's `/proc`. It has no port and takes no config. GoHost restarts it when it exits, waiting longer each time it keeps failing.

## Build and deploy

You need Go, make, curl and shasum, and a node you have claimed with `ghost enrol`.

1. Make this folder a ghost app folder. This writes `secrets/ghost.json`, which git ignores, and keeps the `Makefile`.

   ```sh
   cd services/do-agent
   ghost init
   ```

2. In `secrets/ghost.json`, set `"kind": "service"`, empty the health path, which a service has none of, and add your node under `"hosts"`, as you did for your app:

   ```json
   "kind": "service",
   "health": {"path": "", "timeout": "15s"},
   "hosts": {"production": {"address": "203.0.113.10"}}
   ```

3. Deploy it. This runs `make ghost-build`, which builds `bin/app`, then signs the release and uploads it to the node.

   ```sh
   ghost deploy
   ```

4. Check that it is running. `ghost status` shows its release, how often it has restarted and its last 20 lines of output.

   ```sh
   ghost status
   ```

The graphs appear on the Droplet's page at DigitalOcean a few minutes later.

To build without deploying, run `make ghost-build`. To take it off a node, run `ghost remove --host production`.

## A new version of the agent

Set `VERSION` in the `Makefile` to the new tag and `SHA256` to the SHA-256 of its source archive from GitHub, then run `ghost deploy`.
