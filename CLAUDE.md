# Notes for LLMs writing code

## Go style

- Use a verbose style of error handling with if err != nil on its own line
- Keep request contexts for request-scoped data, cancellation and deadlines.
- HTTP handlers are package-level `func HandleThing(w http.ResponseWriter, r *http.Request)`
- Configure shared dependencies for handlers at startup.

## Avoid

- Try to send the result of tool calls to logs where you can see them.
- Exclude .env and env files in searches and use git grep where you can.
- Avoid reading key files or checking in any secrets or key files
- Avoid printing secrets from env files, try to use tools just to check structure rather than reading these files.

## Build and test

- After changing ghost code `make ghost`
- After changing gohost code `make image` and `make check-deploy`
- On a change to gohost boot, GRUB, upgrades or the update client, also recommend `make check-upgrade`; to activation or uploads `make check-recovery`; to claiming `make check-claim`. Recommend `make check-deploy-extended` only for a large change across these.
- If node settings change also recommend `make check-nodes`
- After code changes run tests with `go test ./...`
- Use `make start-image` and `make stop-image`
- Prefer tests that open no sockets: `net.Pipe` or a fake `http.RoundTripper`.
- Keep waits in `make check-deploy` as short as a passing run allows.
- `make image` and the `make check` commands write their own logs under `output/log/` prefer this to asking the user to copy and paste output.

## Layout

- `ghost/`: the CLI tool used by humans to manage upgrades and deploys
- `gohost/`: the PID 1 runtime which coordinates the processes on the server.
- `apps/web/`: the website at ghostlinux.dev, and the update files nodes fetch through updates.ghostlinux.dev
- `apps/canary/`: the canary app: it serves its version at /, checks use it, and a node of it follows the testing channel
- `services/do-agent/` is a background service for stats on DO droplets, deployed with `ghost deploy`.
- `src/build/`: the kernel and image build.
- `src/lib/`: shared Go libraries.
- `src/tests/`: the boot, deploy and node checks.
- `*/secrets/` is ignored by Git and holds each app's config.
- Operator credentials are outisde the repo at `~/.config/ghost/`
- One image serves every node. `ghost enrol` sends a node its settings and `ghost deploy` its app.
- GoHost prints its events on the console, and posts them to a node's `log_url` if it has one.
