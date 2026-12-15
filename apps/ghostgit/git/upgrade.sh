#!/bin/sh
# upgrade.sh publishes a new git helper and pins it. make upgrade-git runs it
# in this folder, on main, with main pushed:
#
#   1. It pins the latest release of git from kernel.org, or GIT_VERSION, with
#      the SHA-256 that kernel.org lists for it, and commits and pushes that.
#      The helper pins are left as they are, so ghost-build keeps downloading
#      the old helper until the new one is pinned.
#   2. It waits for the git-helper workflow to build that commit, and
#      downloads its build. With VERIFY=1 it builds the helper here as well,
#      with make from-source, and stops if the two differ.
#   3. It publishes the build with make publish-helper, as the next git_
#      release of that version, and commits and pushes the pins.
#   4. It waits for the workflow on the pins' commit, which fails unless its
#      own build matches the published helper.
#
# With REBUILD=1 it publishes a new helper of the pinned git, after a change
# to zlib, the flags or the build image is committed and pushed. With
# DRY_RUN=1 it only shows the pinned and latest versions. If it stops partway,
# run it again: it carries on from the commit it pushed, and a release already
# published is checked rather than published again.
set -eu

: "${HELPER_REPO:?}" "${PINNED_VERSION:?}" "${PINNED_SHA256:?}"
PINNED_RELEASE=${PINNED_RELEASE:-}
REMOTE=origin
WORKFLOW=git-helper
ASSET=git-linux-amd64
CDN=https://cdn.kernel.org/pub/software/scm/git

fail() {
	printf 'Git upgrade failed: %s\n' "$*" >&2
	exit 1
}

# set_pin NAME VALUE sets NAME ?= VALUE in the Makefile. -i.bak works with
# both BSD and GNU sed.
set_pin() {
	sed -i.bak -e "s/^$1 ?=.*/$1 ?= $2/" Makefile
	rm -f Makefile.bak
}

# run_for COMMIT prints the latest git-helper run of COMMIT, if any.
run_for() {
	gh run list --repo "$HELPER_REPO" --workflow "$WORKFLOW" --commit "$1" --limit 1 --json databaseId --jq '.[0].databaseId // empty'
}

# wait_for COMMIT waits for a run of COMMIT to start, then for it to finish,
# and prints its id. It fails if the run fails.
wait_for() {
	tries=0
	run=$(run_for "$1")
	while [ -z "$run" ]; do
		tries=$((tries + 1))
		[ "$tries" -le 36 ] || fail "no $WORKFLOW run started for $1 in three minutes"
		sleep 5
		run=$(run_for "$1")
	done
	printf 'Waiting for %s run %s: https://github.com/%s/actions/runs/%s\n' "$WORKFLOW" "$run" "$HELPER_REPO" "$run" >&2
	gh run watch "$run" --repo "$HELPER_REPO" --interval 10 --exit-status >&2 || fail "$WORKFLOW run $run failed: https://github.com/$HELPER_REPO/actions/runs/$run"
	echo "$run"
}

sums=$(curl -fsSL --retry 3 --retry-all-errors "$CDN/sha256sums.asc") || fail "could not fetch $CDN/sha256sums.asc"
latest=$(printf '%s\n' "$sums" | sed -n 's/^[0-9a-f]\{64\}  git-\([0-9]*\.[0-9]*\.[0-9]*\)\.tar\.xz$/\1/p' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
version=${GIT_VERSION:-$latest}
sha=$(printf '%s\n' "$sums" | awk -v name="git-$version.tar.xz" '$2 == name && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { print $1 }')
[ -n "$sha" ] || fail "kernel.org lists no SHA-256 for git-$version.tar.xz"

printf 'Pinned: git %s, helper %s\n' "$PINNED_VERSION" "${PINNED_RELEASE:-none}"
printf 'Latest: git %s\n' "$latest"
case "$PINNED_RELEASE" in
git_"$version"-*) current=yes ;;
*) current= ;;
esac
if [ "$version" = "$PINNED_VERSION" ] && [ "$sha" != "$PINNED_SHA256" ]; then
	fail "the pinned SHA-256 of git $version is not the one kernel.org lists, $sha"
fi
if [ -n "$current" ] && [ -z "${REBUILD:-}" ]; then
	echo "The helper of git $version is published and pinned. To publish a new one of the same git, after a change to zlib, the flags or the build image, run make upgrade-git REBUILD=1."
	exit 0
fi
if [ -n "${DRY_RUN:-}" ]; then
	echo "make upgrade-git would build the helper of git $version in CI, publish it and pin it."
	exit 0
fi

[ "$(git symbolic-ref --quiet --short HEAD || true)" = main ] || fail "run it on main, whose pushes the $WORKFLOW workflow builds"
git diff --quiet HEAD -- Makefile || fail "apps/ghostgit/git/Makefile has uncommitted changes: commit or undo them first"
git fetch --quiet --tags "$REMOTE"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$REMOTE/main")" ] || fail "main is not the same as $REMOTE/main: push or pull first"

if [ "$version" != "$PINNED_VERSION" ]; then
	set_pin VERSION "$version"
	set_pin SHA256 "$sha"
	git commit --quiet -m "Build the git helper from git $version" -- Makefile
	git push --quiet "$REMOTE" HEAD:main
	echo "Pushed the pin of git $version."
elif [ -z "$(run_for "$(git rev-parse HEAD)")" ]; then
	# A rebuild, or a commit the workflow's paths do not cover.
	gh workflow run "$WORKFLOW" --repo "$HELPER_REPO" --ref main
	echo "Started the $WORKFLOW workflow on main."
fi
commit=$(git rev-parse HEAD)

run=$(wait_for "$commit")
dir=build/upgrade-$run
mkdir -p "$dir"
rm -f "$dir/$ASSET"
gh run download "$run" --repo "$HELPER_REPO" --name "$ASSET" --dir "$dir"
file=$dir/$ASSET
sum=$(shasum -a 256 "$file" | cut -d' ' -f1)
echo "CI built $sum."
if [ -n "${VERIFY:-}" ]; then
	make --no-print-directory from-source
	here=$(shasum -a 256 bin/app | cut -d' ' -f1)
	[ "$here" = "$sum" ] || fail "the build here, $here, does not match CI's, $sum: nothing was published"
	echo "The build here matches CI's."
fi

# A release already made from this commit is used again, as after a run that
# stopped partway; otherwise the next number of this version.
release=$(git tag --list "git_$version-*" --points-at "$commit" | tail -n 1)
if [ -z "$release" ]; then
	last=$(git tag --list "git_$version-*" | sed "s/^git_$version-//" | grep -E '^[0-9]+$' | sort -n | tail -n 1 || true)
	release=git_$version-$((${last:-0} + 1))
fi
if [ "$(gh release view "$release" --repo "$HELPER_REPO" --json isDraft --jq .isDraft 2>/dev/null || true)" = false ]; then
	curl -fsSL --retry 3 --retry-all-errors -o "$dir/published" "https://github.com/$HELPER_REPO/releases/download/$release/$ASSET"
	[ "$(shasum -a 256 "$dir/published" | cut -d' ' -f1)" = "$sum" ] || fail "the published $release does not match run $run"
	echo "$release is already published, and matches."
else
	make --no-print-directory publish-helper VERSION="$version" RELEASE="$release" FILE="$file" COMMIT="$commit"
fi

set_pin HELPER_RELEASE "$release"
set_pin HELPER_SHA256 "$sum"
git commit --quiet -m "Pin the git helper $release" -- Makefile
git push --quiet "$REMOTE" HEAD:main || fail "the pins are committed but not pushed: pull, then push main"
pins=$(git rev-parse HEAD)
echo "Pushed the pins of $release. CI now builds it again to check them."
wait_for "$pins" >/dev/null || exit 1
printf '\nGit %s is published as %s and pinned. Deploy it with ghost deploy in apps/ghostgit/git.\n' "$version" "$release"
