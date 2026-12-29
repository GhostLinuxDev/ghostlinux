# Ghost Linux tests

Run these commands from the repository root. Start with `make test` for Go tests. For the integration checks, install the [build tools](../CONTRIBUTING.md#requirements) and start Docker. These checks boot Ghost Linux in QEMU and exercise it through HTTP and the `ghost` CLI.

## Start here

| Command | What it checks |
| --- | --- |
| `make test` | Runs Go tests without Docker, QEMU or access to the top-level `keys/` directory. This includes the web packages and `src/lib/keys`. |
| `make check-local` | Prepares temporary disks with disposable keys and runs `check` and `check-deploy`. No existing image or operator setup is needed. |
| `make check-manager` | Kills the manager after the first app crash in a disposable image. Checks that the third crash still triggers rollback and HTTPS serves the previous release. |
| `make check-previous` | Boots the newest reachable release tag, deploys twice, then upgrades to the working tree and checks the app, rollback release and node identity. Set `PREVIOUS_RELEASE` to test a specific tag. |

## Run image checks

**Never use live operator keys or passphrases in tests.** The [test runner](check-local/main.go) generates disposable keys in an isolated configuration directory. It ignores your `NODE_LIST` and removes the workspace on exit. Use the Make targets below. The deploy and node drivers fail without the disposable operator.

If you just ran `make image`, the runner reuses the keyless disk read-only. It adds the test certificate and public list to disposable copies. Missing or outdated build outputs trigger a keyless build in the temporary workspace. The manager check replaces PID 1 only in its test copy.

`make check-previous` downloads the signed manifest and keyless disk from GitHub Releases into `output/check-previous/<tag>/`. It verifies the release signature, tag, disk size and SHA-256 on every run, including offline cache hits. It never builds the previous release. If a cached file is damaged, remove that tag’s cache directory and retry. The public verification key in [previous.go](check-local/previous.go) must be updated when the project rotates its release signer.

Only the standalone diskless checks (`make check` and `make check-dhcp`) need a prior `make build NODE_LIST=`.

| Command | What it checks |
| --- | --- |
| `make check` | Boots without a disk using a static IP, checks PID 1 and the canary's user, then requests `/info`. |
| `make check-dhcp` | Runs the same boot check and requires a DHCP lease. |
| `make check-deploy` | Enrols a node, deploys and replaces an app, and checks HTTPS, isolation, private networking, services, continuous HTTPS during a helper update, volumes and settings across a restart. |
| `make check-upgrade` | Runs the deploy checks plus kernel and GoHost upgrades, the update feed and fallback from a failed boot. |
| `make check-recovery` | Runs the deploy checks plus rejected releases, automatic rollback, crash recovery, interrupted uploads and power loss. |
| `make check-claim` | Claims a fresh node with its console code and checks that missing and incorrect codes fail. |
| `make check-nodes` | Deploys one app to two nodes and checks that one keeps serving while the other restarts. |
| `make check-rotate` | Rotates root and deploy keys on two nodes and checks that both retain their node keys. Checks that retired keys and old lists are rejected, including after restart. |
| `make check-git` | Deploys GhostGit and its Git helper with a volume, then checks pushes, clones and access permissions over HTTPS. |

## Run a group

- `make check-deploy-extended` runs the deploy, upgrade, recovery and claim checks together, then `check-nodes` and `check-rotate`.
- `make check-all` runs `check`, `check-dhcp`, `check-deploy-extended` and `check-git` in order. It stops at the first failure.

Run `check-local`, `check-manager`, `check-previous`, Go tests and `make check-reproducible` separately. The reproducibility check rebuilds the release twice and compares file hashes. It clears cached builds and staged release files, so save any release work first.

## Find a failure

The diskless [boot checks](check-boot) print the console on failure. Other checks write logs under `output/log/`. Start with the log named for the failing command.
