# Deploy /helpers/git before ghostgit. ghost-build verifies the pinned static Linux
# helper against HELPER_SHA256. CI and unpinned builds use from-source with musl
# and pinned zlib. Run make upgrade-git at the repository root to update. For
# manual publication, download the workflow artifact, run make publish-helper
# RELEASE=git_<version>-<n> FILE=<path> and commit the printed pins for CI
# verification.

VERSION ?= 2.56.1
SHA256 ?= f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
ARCHIVE = build/git-$(VERSION).tar.xz
# zlib is built from source, as Debian has none for musl.
ZLIB_VERSION ?= 1.4
ZLIB_SHA256 ?= 4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c
ZLIB_ARCHIVE = build/zlib-$(ZLIB_VERSION).tar.xz
# Increment n in git_<version>-<n> for rebuilds with the same Git version.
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
# Recheck cached downloads on every build before copying to bin/app.
ghost-build: $(HELPER_FILE)
	@case "$(HELPER_RELEASE)" in git_$(VERSION)-*) ;; *) echo "Note: the published helper $(HELPER_RELEASE) is not of git $(VERSION): publish a new one with make publish-helper." >&2 ;; esac
	printf '%s  %s\n' "$(HELPER_SHA256)" "$(HELPER_FILE)" | shasum -a 256 -c -
	mkdir -p bin
	cp "$(HELPER_FILE)" bin/app.tmp
	chmod 0755 bin/app.tmp
	mv bin/app.tmp bin/app
endif

# Retry dropped CDN streams and verify the checksum after download.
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

# Always rebuild locally so a cached download cannot pass verification as a source
# build. CI reuses builder layers via DOCKER_CACHE=gha.
from-source: $(ARCHIVE) $(ZLIB_ARCHIVE)
	mkdir -p bin
	rm -f bin/app
	$(MAKE) --no-print-directory -C "$(TOP)" builders
	docker run --rm $(PLATFORM) -e VERSION=$(VERSION) -e ZLIB_VERSION=$(ZLIB_VERSION) -v "$(CURDIR)":/git gohost-builder sh /git/build.sh
	shasum -a 256 bin/app

# Publish the workflow artifact from COMMIT (default HEAD), already on a
# HELPER_REMOTE branch so pushing the signed tag cannot introduce commits. Verify
# the tag and attach the file before publishing the immutable draft. Reserve latest
# for GoHost. Retries reuse matching tags and drafts but reject published releases.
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
