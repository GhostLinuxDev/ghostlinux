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
- On a change to gohost boot, GRUB, upgrades or the update client, also recommend `make check-upgrade`; to activation or uploads `make check-recovery`; to claiming `make check-claim`. Recommend `make check-deploy-extended`, which also runs `make check-nodes` and `make check-rotate`, only for a large change across these.
- If node settings change also recommend `make check-nodes`
- On a change to keys, key lists, roots, node certificates or `ghost enrol --rekey`, also recommend `make check-rotate`.
- On a change to early boot or networking, also recommend `make check` and `make check-dhcp`, which boot the initramfs with no disk.
- `make check-all` runs every check above in turn and is slow: recommend it only when asked or before a release.
- After code changes run tests with `go test ./...`
- Prefer tests that open no sockets: `net.Pipe` or a fake `http.RoundTripper`.
- Keep waits in `make check-deploy` as short as a passing run allows.
- `make ghost`, `make image`, `make start-image` and the checks write their own logs under `output/log/`: prefer these to asking the user to copy and paste output. `make check` and `make check-dhcp` are the exception and print the boot log only when they fail.
