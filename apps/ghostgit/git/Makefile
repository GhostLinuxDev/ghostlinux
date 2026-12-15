# The git helper: a static git for x86-64 Linux, which ghostgit runs at
# /helpers/git. ghost build and ghost deploy run make ghost-build in this
# folder, which downloads the published helper named by HELPER_RELEASE from
# the project's GitHub releases and checks it against HELPER_SHA256, so that
# deploying it needs neither Docker nor a compiler. Deploy it before an app
# release that lists it.
#
# make from-source builds the helper from this pinned release of git's source,
# with musl and a pinned zlib built beside it, in GoHost's one build image,
# src/build/Dockerfile. The git-helper workflow runs it in CI, and it checks a
# pin on the Mac or builds a new version of git. Until a helper is pinned,
# ghost-build runs it too.
#
# A new helper: make upgrade-git in the repository's root pins the latest git,
# has the git-helper workflow build it, publishes the build and pins it, as
# upgrade.sh explains. By hand: change the pins below, run the workflow,
# download its artifact, then make publish-helper RELEASE=git_<version>-<n>
# FILE=<path to git-linux-amd64> and commit the pins it prints. The workflow
# builds again on that commit and fails if its build does not match.

VERSION ?= 2.56.1
SHA256 ?= f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
ARCHIVE = build/git-$(VERSION).tar.xz
# zlib is built from source, as Debian has none for musl.
ZLIB_VERSION ?= 1.4
ZLIB_SHA256 ?= 4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c
ZLIB_ARCHIVE = build/zlib-$(ZLIB_VERSION).tar.xz
# The published helper: a release on a git_ tag, such as git_2.56.1-1, with
# the file git-linux-amd64. The number after git's version counts helpers
# built from that version, so a new zlib, new flags or a new build image give
# a new helper without a new git. Empty until the first is published.
HELPER_RELEASE ?= git_2.56.1-1
HELPER_SHA256 ?= 0b4a163b301fde661c8e1275f6af159dd7db1031944d9a4a0421ceb90d761667
HELPER_REPO = GhostLinuxDev/ghostlinux
HELPER_ASSET = git-linux-amd64
HELPER_FILE = build/$(HELPER_ASSET)-$(HELPER_RELEASE)
TOP = $(abspath $(CURDIR)/../../..)
PLATFORM = --platform linux/amd64

.PHONY: ghost-build from-source publish-helper upgrade clean

ifeq ($(HELPER_SHA256),)
ghost-build: from-source
else
# The download is kept in build/ under its release's name and checked again
# on every build, so a file changed since cannot reach bin/app.
ghost-build: $(HELPER_FILE)
	@case "$(HELPER_RELEASE)" in git_$(VERSION)-*) ;; *) echo "Note: the published helper $(HELPER_RELEASE) is not of git $(VERSION): publish a new one with make publish-helper." >&2 ;; esac
	printf '%s  %s\n' "$(HELPER_SHA256)" "$(HELPER_FILE)" | shasum -a 256 -c -
	mkdir -p bin
	cp "$(HELPER_FILE)" bin/app.tmp
	chmod 0755 bin/app.tmp
	mv bin/app.tmp bin/app
endif

# Each download retries any error, not only those curl retries by default, as
# the CDNs drop HTTP/2 streams now and then. The checksum catches a bad copy.
$(HELPER_FILE):
	mkdir -p build
	curl -fsSL --retry 3 --retry-all-errors -o "$@.part" "https://github.com/$(HELPER_REPO)/releases/download/$(HELPER_RELEASE)/$(HELPER_ASSET)"
	printf '%s  %s\n' "$(HELPER_SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

$(ARCHIVE):
	mkdir -p build
	curl -fsSL --retry 3 --retry-all-errors -o "$@.part" "https://cdn.kernel.org/pub/software/scm/git/git-$(VERSION).tar.xz"
	printf '%s  %s\n' "$(SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

$(ZLIB_ARCHIVE):
	mkdir -p build
	curl -fsSL --retry 3 --retry-all-errors -o "$@.part" "https://github.com/madler/zlib/releases/download/v$(ZLIB_VERSION)/zlib-$(ZLIB_VERSION).tar.xz"
	printf '%s  %s\n' "$(ZLIB_SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

# from-source always builds, so that it never passes off a downloaded helper
# as one built here. The build image comes from the top Makefile's builders,
# which reads CI's Actions cache when DOCKER_CACHE=gha is given.
from-source: $(ARCHIVE) $(ZLIB_ARCHIVE)
	mkdir -p bin
	rm -f bin/app
	$(MAKE) --no-print-directory -C "$(TOP)" builders
	docker run --rm $(PLATFORM) -e VERSION=$(VERSION) -e ZLIB_VERSION=$(ZLIB_VERSION) -v "$(CURDIR)":/git gohost-builder sh /git/build.sh
	shasum -a 256 bin/app

# publish-helper publishes FILE, the helper from a git-helper workflow run, as
# RELEASE, then prints the pins to commit. COMMIT, by default HEAD, must be
# the commit the workflow built, and already on a branch of HELPER_REMOTE, as
# pushing a tag would otherwise push its commit too. It is tagged RELEASE with
# a signed tag, as the r tags are, which is pushed, and the release is made on
# that tag with --verify-tag, so GitHub never makes the tag itself. The
# release is made as a draft, the file attached, and then published, so that
# it is complete before anyone can download it, as immutable releases need.
# It is never the latest release: that is GoHost's. Run it again after a
# failure: a tag already at COMMIT is checked and kept, and a draft release
# has its file attached again, but a release already published is refused.
COMMIT ?= HEAD
HELPER_REMOTE ?= origin

publish-helper:
	@test -n "$(RELEASE)" -a -n "$(FILE)" || { echo "Usage: make publish-helper RELEASE=git_$(VERSION)-<n> FILE=<path to $(HELPER_ASSET)> [COMMIT=<commit>]" >&2; exit 1; }
	@case "$(RELEASE)" in git_$(VERSION)-[0-9]*) ;; *) echo "RELEASE must be git_$(VERSION)-<n>, for git $(VERSION)" >&2; exit 1 ;; esac
	@test -f "$(FILE)" || { echo "$(FILE) is not a file" >&2; exit 1; }
	@set -e; \
	commit=$$(git rev-parse --verify "$(COMMIT)^{commit}"); \
	git fetch --quiet "$(HELPER_REMOTE)"; \
	if [ -z "$$(git branch -r --contains "$$commit" --list "$(HELPER_REMOTE)/*")" ]; then \
		echo "Commit $$commit is on no branch of $(HELPER_REMOTE): push it, and build it with the git-helper workflow, first." >&2; exit 1; \
	fi; \
	if git rev-parse --verify --quiet "refs/tags/$(RELEASE)" >/dev/null; then \
		tagged=$$(git rev-parse "refs/tags/$(RELEASE)^{commit}"); \
		if [ "$$tagged" != "$$commit" ]; then echo "Tag $(RELEASE) is at $$tagged, not $$commit" >&2; exit 1; fi; \
		git tag -v "$(RELEASE)"; \
	else \
		git tag -s -m "Git helper $(RELEASE): git $(VERSION) with zlib $(ZLIB_VERSION)" "$(RELEASE)" "$$commit"; \
	fi; \
	git push "$(HELPER_REMOTE)" "refs/tags/$(RELEASE)"; \
	mkdir -p build/publish; \
	cp "$(FILE)" "build/publish/$(HELPER_ASSET)"; \
	sum=$$(shasum -a 256 "build/publish/$(HELPER_ASSET)" | cut -d' ' -f1); \
	if draft=$$(gh release view "$(RELEASE)" --repo "$(HELPER_REPO)" --json isDraft --jq .isDraft 2>/dev/null); then \
		if [ "$$draft" != true ]; then echo "Release $(RELEASE) is already published: publish a new helper as the next number." >&2; exit 1; fi; \
		gh release upload "$(RELEASE)" --repo "$(HELPER_REPO)" --clobber "build/publish/$(HELPER_ASSET)"; \
	else \
		gh release create "$(RELEASE)" --repo "$(HELPER_REPO)" --verify-tag --draft --latest=false \
			--title "$(RELEASE)" \
			--notes "The git helper: git $(VERSION) with zlib $(ZLIB_VERSION), static for x86-64 Linux, built from commit $$commit by the git-helper workflow. SHA-256 $$sum." \
			"build/publish/$(HELPER_ASSET)"; \
	fi; \
	gh release edit "$(RELEASE)" --repo "$(HELPER_REPO)" --draft=false --latest=false; \
	printf '\nPublished %s. Commit these pins in apps/ghostgit/git/Makefile:\n\nHELPER_RELEASE ?= %s\nHELPER_SHA256 ?= %s\n' "$(RELEASE)" "$(RELEASE)" "$$sum"

# upgrade is make upgrade-git in the repository's root.
upgrade:
	@HELPER_REPO="$(HELPER_REPO)" PINNED_VERSION="$(VERSION)" PINNED_SHA256="$(SHA256)" PINNED_RELEASE="$(HELPER_RELEASE)" \
		GIT_VERSION="$(GIT_VERSION)" REBUILD="$(REBUILD)" VERIFY="$(VERIFY)" DRY_RUN="$(DRY_RUN)" sh upgrade.sh

clean:
	rm -rf build bin
