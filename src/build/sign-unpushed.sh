#!/bin/sh
# Recreate local commits from their existing trees. Move the branch only
# once every signature succeeds, without touching the index or worktree.
set -eu

branch=$(git symbolic-ref -q HEAD) || { echo "Check out a branch first." >&2; exit 1; }
tip=$(git rev-parse --verify HEAD)
remote=$(git for-each-ref --format='%(upstream:remotename)' "$branch")
ref=$(git for-each-ref --format='%(upstream:remoteref)' "$branch")
if [ -z "$remote" ] || [ -z "$ref" ] || [ "$remote" = . ]; then
	echo "Set a remote upstream for ${branch#refs/heads/} first." >&2
	exit 1
fi
git fetch --no-tags --no-recurse-submodules "$remote" "$ref"
base=$(git rev-parse --verify FETCH_HEAD)

work=$(mktemp -d "${TMPDIR:-/tmp}/sign-unpushed.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
git rev-list --reverse --topo-order --parents "$tip" "^$base" --not --remotes > "$work/commits"
if [ ! -s "$work/commits" ]; then
	echo "No unpushed commits to sign."
	exit 0
fi

# Parents come first. Keep each merge's parent order and reuse the original
# IDs for parents already on a remote branch.
count=0
while read -r commit parents; do
	set --
	for parent in $parents; do
		if [ -f "$work/$parent" ]; then
			parent=$(cat "$work/$parent")
		fi
		set -- "$@" -p "$parent"
	done
	git show -s --no-notes --no-show-signature --format='format:%T%n%an%n%ae%n%aI%n%B' "$commit" > "$work/input"
	{
		IFS= read -r tree
		IFS= read -r GIT_AUTHOR_NAME
		IFS= read -r GIT_AUTHOR_EMAIL
		IFS= read -r GIT_AUTHOR_DATE
		export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE
		git commit-tree -S "$tree" "$@" > "$work/$commit"
	} < "$work/input"
	count=$((count + 1))
done < "$work/commits"

new=$(cat "$work/$tip")
git update-ref -m "sign-unpushed: sign $count local commits" "$branch" "$new" "$tip"
echo "Signed $count commits on ${branch#refs/heads/}. Previous tip: $tip"
