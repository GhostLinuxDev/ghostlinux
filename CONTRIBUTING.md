# Building and contributing to Ghost Linux

## Requirements

The build and test tools are written in Go, apart from the kernel and image build script `src/build/build-kernel.sh`, which runs in Docker.

- Go 1.27.5 or newer.
- Docker, able to run linux/amd64 containers. On an Apple Silicon Mac, turn on Rosetta in Docker Desktop's settings to speed up the kernel build.
- QEMU, for `qemu-system-x86_64`, to run the image and the checks.
- git, make, nc and shasum.
- Rust is used for the small demo rust app but not required for anything else.

Start Docker and run `make check-local` from the repository root. It builds disposable images with temporary keys and runs the boot and deploy checks in QEMU. See `output/log/check-local.log` for the results and the [test guide](tests/README.md) for the other checks.

For a kernel and initramfs only, run `make build`. To build a private disk image for interactive use, run `make image NODE_LIST=/path/to/operator.json` with [your signed key list](ghost/README.md#first-deploy). The default list belongs to the project.

### Local HTTPS with QEMU

After building the private image, run `make start-image`. In your app's `secrets/ghost.json`, add a host named `local` with `"address": "127.0.0.1:44678"`, `"https": "app.localhost"` and `"manual": true`. Run `ghost enrol --host local` and `ghost deploy local` from the app directory.

Return to the repository root. QEMU uses a separate disk copy with a test certificate. To check the app without changing DNS or your system trust store, run

```sh
curl --cacert output/qemu/web.crt --resolve app.localhost:8443:127.0.0.1 https://app.localhost:8443/
```

Run `make stop-image` when finished.

## Sign local commits

Run `make sign-unpushed` before tagging or pushing. Git fetches the current branch's upstream and signs each local commit with your configured signing key. Commits already on the upstream or other known remote branches keep their IDs.

Only the current branch moves, and only after every signature succeeds. The command preserves authors, messages, file contents and merges. It leaves your working files, staging area and tags alone. Review the new commits with `git log --show-signature '@{upstream}..HEAD'` before pushing.

## Release process

This section is for the project's own releases of the kernel and GoHost, which nodes upgrade to. A release is named by its month and its number in it, such as 2026.12.9, and tagged with an `r`, as `r2026.12.9`. From 2027 the number has two digits, as in 2027.01.01, so that releases sort in order by name. Nodes older than 2026.12.11 cannot read those names, so upgrade them to 2026.12.11 first. The `v` tags are ghost's own, for `go install`, and build no image.

1. Run `make image` and `make check-deploy` on `main`. Run any other checks the change calls for, such as `make check-upgrade`.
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

   ```sh
   ghost release verify 2026.12.9
   ```

4. Publish it. This attaches the files and the signed manifest to the tag's release on GitHub, then points the testing channel at it, or the channel `--channel` names.

   ```sh
   ghost release publish 2026.12.9
   ```

5. Once nodes on testing run it well, point stable at it. Pointing a channel at an older release pulls back a bad one that nodes have staged and not yet installed.

   ```sh
   ghost release promote stable 2026.12.9
   ```

Nodes on a channel find its release within a day and install it in their update window. `ghost upgrade --release 2026.12.9` sends it to a node sooner.

A release holds the image with no keys, `gohost-linux-<version>.img`, and its boot file `initramfs-node.cpio.gz`. A new node booted from it shows a claim code on its console and is claimed with `ghost enrol`. `make image` also builds a private image, `gohost-linux-<version>-keys.img`, which carries the signed key list `NODE_LIST` names, so that its nodes trust your roots at boot. It is for your own nodes and `make start-image` and the checks, and is never released. Because `make release-hashes` builds with no key list, run `make image` again after it before running the checks.

A build at exactly an `r` tag, with no changes to tracked files, stamps GoHost with the tag, as a release's build here and in CI does. A node booted from that release's image then knows which release it runs, and never takes an older one from its channel. Any other build is unstamped, and its node takes whatever release its channel names.

## AI Usage

This project has used LLMs, primarily Claude. AI contributions are welcome as long as the contributor understands and can explain the changes coherently. Long floods of text generated by LLMs in issues or PRs are not welcome and should usually be avoided.
