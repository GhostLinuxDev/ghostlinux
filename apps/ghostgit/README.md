# Ghost Git

A full git binary behind a simple wrapper app. ghostgit serves bare repositories over git's smart HTTP protocol, so that `git clone`, `fetch` and `push` work over HTTPS with a token as the password. For each fetch or push it runs the git helper, which GoHost puts at `/helpers/git`, and it keeps the repositories on the node's volume. It offers four routes:

- `GET /health` answers 200 with `ok:` and the helper's git version, or 503 if git or the volume can't be used. It needs no token.
- `POST /admin/repos` creates a repository. It needs a token with the admin right. `make repo` below sends it.
- `DELETE /admin/repos/<name>` deletes a repository with no branches or tags, and refuses any other. It needs a token with the admin right. `make delete-repo` below sends it.
- Everything else is git's smart HTTP protocol: `/<name>.git/info/refs`, `/<name>.git/git-upload-pack` for a clone or fetch, and `/<name>.git/git-receive-pack` for a push.

Every route is served over HTTPS only. The node's proxy holds the TLS certificate, from Let's Encrypt, and passes requests to ghostgit on the node itself, so tokens and repositories never cross the network unencrypted. Port 80 is closed unless the host sets `redirect_port_80`, and even then it only redirects a GET to HTTPS and refuses a push, before git has sent a token. Use `https://` URLs, as git sends the token with every request.

## Set up

ghostgit needs two deploys to a new node, in this order: the git helper, then the app.

1. The git helper, in `git/`, is a static git that GoHost puts at `/helpers/git`. Its `ghost.json` names the same hosts as the app's, with `"kind": "helper"`. The build downloads the published helper from the project's GitHub releases and checks it against the SHA-256 pinned in `git/Makefile`, so it needs neither Docker nor a compiler. `make from-source` builds it from git's source in Docker instead, which is how the pin can be checked. From `git/`:

   ```
   ghost deploy
   ```

2. The app's `ghost.json` names the node, its HTTPS hostname, the volume that holds the repositories, and the helper, under `"helpers": ["git"]`. A node refuses a release that lists a helper it doesn't have, so deploy the helper first. From this folder:

   ```
   ghost deploy
   ```

Later, deploy only what has changed: the app on its own, or the helper to update git. A new helper release restarts the app on it. If that breaks ghostgit, `ghost rollback` from `git/` puts the helper back. `ghost status` in either folder shows what the node runs.

### Large pushes and clones

A push or a clone is one HTTPS request, and the node's proxy limits its size and time: by default 100 MiB sent, 5 minutes to send it and 10 minutes to answer, too little for a large repository. Two settings in `ghost.json` raise the limits:

```
"max_request_bytes": 4294967296,
"request_timeout": "1h"
```

- `max_request_bytes` is the most a client may send in one request, in bytes, which limits a push. A clone sends little, so only the time limits it. This sets 4 GiB, and it may be up to 8 GiB, which is 8589934592.
- `request_timeout` is the longest a request may take, sending and answering, such as a push or a clone over a slow connection. It may be up to `3h`.

Raise them and run `ghost deploy`. ghostgit's own limits are the most these settings allow, so the settings in `ghost.json` are the ones that apply. A push larger than 8 GiB has to be split, by pushing older commits first.

## Tokens

Each token is a line in `secrets/app.env`, which holds its SHA-256 hash, never the token itself. Make one on your laptop, from this folder, naming whose token it is and its rights:

```
go run . token <name> 'push=*:admin'
```

The name appears in the server's log lines. It prints the line for `secrets/app.env` and the token. Add the line and run `ghost deploy`, then give the token to its user, once, privately: it isn't stored anywhere.

Rights are separated by colons:

- `read=<repos>` may clone and fetch the repositories named, separated by commas, or `*` for all.
- `push=<repos>` may push to them, and read them too.
- `admin` may create repositories.
- `expires=2027-12-31` is the last day, in UTC, the token works.

For example `read=website,tools:expires=2027-12-31` reads two repositories until the end of 2027.

git sends the token as the password. The username is ignored, so any name works, and putting one in the URL, as in `https://user@git.example.com/project.git`, saves git asking for it. A client that gets 20 passwords wrong in a minute is refused until the minute is up.

## Create a repository

Set the server's address in `secrets/local.env`, which git ignores:

```
GHOST_GIT_SERVER=https://git.example.com
```

Then, from this folder:

```
make repo project
```

It signs in as `$USER`, and curl asks for the password, which is a token with the admin right. Names are lowercase letters, digits, `-` and `_`, up to 100 characters with one folder at most, as in `make repo team/project`. Options go after the name:

- `PUBLIC=true` lets anyone clone and fetch it without a token. Pushing always needs a token with push rights.
- `BRANCH=trunk` starts it on another branch than `main`.
- `DENY_FORCE_PUSH=true` refuses pushes that rewrite history.
- `FORMAT=sha1` names its objects with SHA-1 in place of the default, SHA-256, for pushing a repository that uses SHA-1. See below.

A repository is private unless it's made public, and to a token that can't read it, it doesn't exist: the server answers "not found". Then clone it:

```
git clone https://git.example.com/project.git
```

### SHA-1 and SHA-256

git names each object by its hash. ghostgit makes repositories with SHA-256, the stronger hash, but git's own default is still SHA-1: a repository made with a plain `git init`, and most on other hosts, use SHA-1. The two can't exchange objects, so a repository on the server takes pushes only from repositories of its own format, and git can't change a repository's format once it's made. Pushing into a repository of the other format fails with "the receiving end does not support this repository's hash algorithm".

To start a new project that uses SHA-256, as the server's repositories do:

```
git init --object-format=sha256
```

To see an existing repository's format, run this in a checkout of it:

```
git rev-parse --show-object-format
```

If it says `sha1`, make the repository on the server to match:

```
make repo project FORMAT=sha1
```

Cloning a repository from the server gives a checkout of its own format, so a clone needs nothing more.

### Delete an empty repository

A repository made with the wrong format, or by mistake, can be deleted while it has no branches or tags:

```
make delete-repo project
```

The server refuses to delete a repository with any branch or tag, so no history can be lost this way. The name is free again afterwards.

## Move an existing repository

To move a repository from another host, such as GitHub, make an empty one with `make repo project`, with `FORMAT=sha1` if the old one uses SHA-1, as most do, then copy every branch and tag into it from a bare copy of the old one. A bare copy has the old host's branches as its own, not only the one a checkout has:

```
git clone --bare https://github.com/owner/project.git project-move.git
```

```
cd project-move.git
```

```
git push https://git.example.com/project.git --all
```

```
git push https://git.example.com/project.git --tags
```

Avoid `git clone --mirror` and `git push --mirror`. A mirror also copies the old host's own refs, such as GitHub's `refs/pull/` for every pull request, which the new repository doesn't need.

Check the copy by cloning it back:

```
git clone https://git.example.com/project.git project-check
```

```
git -C project-check fsck
```

`fsck` should report no errors. Compare `git branch -r` and `git tag` in the clone with the old repository.

Then point your checkouts at the new server. In each one:

```
git remote set-url origin https://git.example.com/project.git
```

To keep pushing to both while you move, add the new server as a second remote instead, with `git remote add ghost https://git.example.com/project.git`, and push to each.

Things that don't move with git:

- Issues, pull requests, wikis, releases and CI settings stay on the old host.
- Git LFS files aren't served: a repository that uses LFS keeps only the pointer files.
- A repository's first push is its whole history, so a large one needs the limits in Large pushes and clones above.

## Limitations

- No Git LFS. Large files stored with LFS can't be pushed or fetched: only their pointer files are kept.
- A repository with history can't be deleted or renamed, and whether it's public, takes force pushes or uses SHA-256 can't be changed after it's made. Only an empty repository can be deleted. The node has no shell, so these wait for routes of their own.
- Only git's smart HTTP protocol is served, over HTTPS: no SSH, no plain HTTP, no dumb HTTP, and no web pages for browsing.
- Tokens are changed only by editing `secrets/app.env` and deploying.
- At most four git processes run at once, as a fetch of a large repository uses a lot of memory. Further requests wait for one to finish.
- A push may be only as large as `max_request_bytes` in `ghost.json` allows, at most 8 GiB, and a push or a clone may take only as long as `request_timeout` allows, at most 3 hours. See Large pushes and clones above.
- Repositories live on one volume on one node. Back them up by cloning them elsewhere, or with your host's volume snapshots.
