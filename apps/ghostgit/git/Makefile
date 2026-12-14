# The git helper: a static git for x86-64 Linux, which ghostgit runs at
# /helpers/git. ghost build and ghost deploy run make ghost-build in this
# folder, which builds bin/app from this pinned release of git's source, with
# musl and a pinned zlib built beside it, in GoHost's one build image,
# src/build/Dockerfile. Deploy it before an app release that lists it.

VERSION ?= 2.56.1
SHA256 ?= f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
ARCHIVE = build/git-$(VERSION).tar.xz
# zlib is built from source, as Debian has none for musl.
ZLIB_VERSION ?= 1.4
ZLIB_SHA256 ?= 4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c
ZLIB_ARCHIVE = build/zlib-$(ZLIB_VERSION).tar.xz
TOP = $(abspath $(CURDIR)/../../..)
PLATFORM = --platform linux/amd64

.PHONY: ghost-build clean

ghost-build: bin/app

$(ARCHIVE):
	mkdir -p build
	curl -fsSL --retry 3 -o "$@.part" "https://mirrors.edge.kernel.org/pub/software/scm/git/git-$(VERSION).tar.xz"
	printf '%s  %s\n' "$(SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

$(ZLIB_ARCHIVE):
	mkdir -p build
	curl -fsSL --retry 3 -o "$@.part" "https://github.com/madler/zlib/releases/download/v$(ZLIB_VERSION)/zlib-$(ZLIB_VERSION).tar.xz"
	printf '%s  %s\n' "$(ZLIB_SHA256)" "$@.part" | shasum -a 256 -c -
	mv "$@.part" "$@"

bin/app: $(ARCHIVE) $(ZLIB_ARCHIVE) build.sh $(TOP)/src/build/Dockerfile
	mkdir -p bin
	docker build $(PLATFORM) -t gohost-builder "$(TOP)/src/build"
	docker run --rm $(PLATFORM) -e VERSION=$(VERSION) -e ZLIB_VERSION=$(ZLIB_VERSION) -v "$(CURDIR)":/git gohost-builder sh /git/build.sh
	shasum -a 256 bin/app

clean:
	rm -rf build bin
