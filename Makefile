# GoHost's Makefile: the image, local nodes and the checks. It works from its
# own folder, and when another Makefile includes it, as another project's may,
# so every path here starts at GOHOST, the folder this file is in.
GOHOST := $(abspath $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST)))))
# The Makefile make was run with, for make to run again.
GOHOST_TOP := $(firstword $(MAKEFILE_LIST))

# Local overrides, such as LINUX_VERSION, as plain NAME=value lines. An image
# takes no settings: ghost enrol gives each node its own. Git ignores .env.
ifneq ($(MAKECMDGOALS),check-local)
ifneq ($(MAKECMDGOALS),check-previous)
-include $(GOHOST)/.env
endif
endif

# GHOST_PASSPHRASE in .env is the deploy key's passphrase, if it has one, passed to
# ghost so that make check-deploy and make check-nodes never ask for it.
ifdef GHOST_PASSPHRASE
export GHOST_PASSPHRASE
endif

# Every Go build and go run uses the toolchain go.mod names, so the Mac and CI
# build the same binaries. If the installed Go is another version, the go
# command downloads that one, checked against the Go checksum database.
GO_TOOLCHAIN := $(shell sed -n 's/^toolchain //p' "$(GOHOST)/go.mod")
ifeq ($(GO_TOOLCHAIN),)
$(error go.mod has no toolchain line)
endif
export GOTOOLCHAIN := $(GO_TOOLCHAIN)

# The time given to every file in the image: the time of the commit being
# built, so the same commit builds the same image, unless the environment sets
# it. Outside Git it is 0.
ifndef SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH := $(or $(shell git -C "$(GOHOST)" log -1 --format=%ct 2>/dev/null),0)
endif
export SOURCE_DATE_EPOCH

# The release tag the checkout is at exactly, such as r2026.12.8, with no
# changes to tracked files, or empty. GoHost is stamped with it, so that a
# node booted from a release's image knows which release it runs and never
# takes an older one from its channel. A release is built at its tag, here
# and in CI, so both stamp the same tag and build the same files. CI passes
# it in, as its make runs as root, which git refuses there.
ifndef NODE_RELEASE
NODE_RELEASE := $(filter-out %-dirty,$(shell git -C "$(GOHOST)" describe --exact-match --tags --dirty --match 'r[0-9]*' 2>/dev/null))
endif
GOHOST_LDFLAGS = -s -w -X github.com/ghostlinuxdev/ghostlinux/gohost/$(1)/src/app.builtTag=$(NODE_RELEASE)

LINUX_VERSION ?= 7.3.9
LINUX_SHA256 ?= 0b4e36affa68dcfe85fee4575e1760060fbf5d47b1794d63f9509c1a5dcc34ae
export LINUX_VERSION LINUX_SHA256
export UPGRADE_MAKE = $(MAKE)

.PHONY: build build-go build-app ghost image image-build release-hashes check-reproducible builders qemu-images start-image stop-image check check-dhcp check-deploy check-upgrade check-recovery check-claim check-git check-deploy-extended check-nodes check-rotate check-all upgrade-kernel upgrade-git

# The canary app goes into the initramfs that make check and make check-dhcp boot with
# no disk. An image carries no app.
build-app:
	mkdir -p "$(GOHOST)/output/tmp"
	GOTMPDIR="$(GOHOST)/output/tmp" $(MAKE) -C "$(GOHOST)/apps/canary" ghost-build

# Build ghost for this machine and install it where the shell finds it. The
# Go output goes to its log, and only the result or the error is printed.
GHOST_LOG = $(GOHOST)/output/log/ghost.log

ghost:
	@mkdir -p "$(GOHOST)/output/tmp" "$(GOHOST)/output/log"
	@if cd "$(GOHOST)" && GOTMPDIR="$(GOHOST)/output/tmp" CGO_ENABLED=0 GOOS="$$(go env GOHOSTOS)" GOARCH="$$(go env GOHOSTARCH)" \
		go install -trimpath -mod=readonly -ldflags='-s -w' ./ghost > "$(GHOST_LOG)" 2>&1; then \
		bin="$$(go env GOBIN)"; \
		printf 'Installed %s\n' "$${bin:-$$(go env GOPATH)/bin}/ghost"; \
	else \
		tail -n 20 "$(GHOST_LOG)"; \
		printf 'ghost build failed. See %s\n' "$(GHOST_LOG)"; \
		exit 1; \
	fi

# ghost keeps the operator's credentials here, outside the checkout.
GHOST_CONFIG ?= $(or $(XDG_CONFIG_HOME),$(HOME)/.config)/ghost
# The signed key list the private image carries, so that a new node booted
# from it trusts its roots: by default the project's, keys/operator.json in
# the checkout. An operator building their own image names their own, such as
# $(GHOST_CONFIG)/keys/operator.json, which ghost root new writes. The release
# image carries no key list, and make release-hashes builds with none.
NODE_LIST ?= $(GOHOST)/keys/operator.json

# The build containers see only what they read, read-only, and output/ and
# images/, which they write. No secret and no .env is in their view. The
# signed key list, of public keys only, is mounted read-only on its own.
# DOCKER_CACHE names a buildx cache backend, gha in CI, that the build image
# reads its layers from, and with DOCKER_CACHE_SAVE=1 writes them to. The Mac
# sets neither and uses Docker's own cache.
comma := ,
docker_cache = $(if $(DOCKER_CACHE),--cache-from type=$(DOCKER_CACHE)$(comma)scope=$(1)$(if $(DOCKER_CACHE_SAVE), --cache-to type=$(DOCKER_CACHE)$(comma)mode=max$(comma)scope=$(1)))
# BUILDER builds the one image every build runs in: the kernel, GRUB's files,
# the disk image, and static helpers built outside this repository.
BUILDER = docker build --platform linux/amd64 $(call docker_cache,gohost-builder) -t gohost-builder "$(GOHOST)/src/build"

# builders builds the build image, and nothing else, so CI can keep its
# layers in its cache.
builders:
	$(BUILDER)

BUILD_MOUNTS = -v "$(GOHOST)/src/build:/gohost/src/build:ro" \
	-v "$(GOHOST)/gohost/bin:/gohost/gohost/bin:ro" \
	-v "$(GOHOST)/apps/canary/bin:/gohost/apps/canary/bin:ro" \
	-v "$(GOHOST)/output:/gohost/output" \
	-v "$(GOHOST)/images:/gohost/images" \
	$(if $(wildcard $(NODE_LIST)),-v "$(abspath $(NODE_LIST)):/gohost/keys/keys.json:ro")

# build-go builds GoHost, manager and proxy for the node, and the canary app.
build-go: build-app
	mkdir -p "$(GOHOST)/output/tmp" "$(GOHOST)/output/log" "$(GOHOST)/images" "$(GOHOST)/gohost/bin"
	cd "$(GOHOST)" && GOTMPDIR="$(GOHOST)/output/tmp" GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='$(call GOHOST_LDFLAGS,manager)' -o gohost/bin/manager ./gohost/manager
	cd "$(GOHOST)" && GOTMPDIR="$(GOHOST)/output/tmp" GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='$(call GOHOST_LDFLAGS,init)' -o gohost/bin/gohost ./gohost/init
	cd "$(GOHOST)" && GOTMPDIR="$(GOHOST)/output/tmp" GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o gohost/bin/proxy ./gohost/proxy

# Each container start costs a second or two under emulation on an Arm Mac,
# so every step of a build runs in one container. BUILD_STEPS copies GRUB's
# modules from the builder, which has the PC GRUB, then builds the kernel,
# or reuses the cached one, and the initramfs files. The kernel step runs
# without SOURCE_DATE_EPOCH, which is only the image's file times and is not
# part of the kernel's cache key.
BUILD_RUN = docker run --rm --platform linux/amd64 -e LINUX_VERSION -e LINUX_SHA256 -e SOURCE_DATE_EPOCH $(BUILD_MOUNTS) gohost-builder sh -c
BUILD_STEPS = sh /gohost/src/build/build-kernel.sh grub && env -u SOURCE_DATE_EPOCH sh /gohost/src/build/build-kernel.sh
# An empty ext4 disk, formatted on the whole disk with no label as
# DigitalOcean formats a volume, which check-deploy attaches a copy of.
VOLUME_STEP = rm -f /gohost/output/check-volume.img && truncate -s 16M /gohost/output/check-volume.img && mkfs.ext4 -q -F /gohost/output/check-volume.img
CHMOD_INITRAMFS = chmod 600 "$(GOHOST)/output/initramfs.cpio.gz" "$(GOHOST)/output/initramfs-node.cpio.gz"; \
	if [ -f "$(GOHOST)/output/initramfs-keys.cpio.gz" ]; then chmod 600 "$(GOHOST)/output/initramfs-keys.cpio.gz"; fi

# build makes the kernel and initramfs files, for make check, with no image.
build: build-go
	$(BUILDER)
	$(BUILD_RUN) '$(BUILD_STEPS)'
	@$(CHMOD_INITRAMFS)

IMAGE_LOG = $(GOHOST)/output/log/gohost-image.log

image:
	@mkdir -p "$(GOHOST)/output/log"
	@printf 'Building image (log: %s)\n' "$(IMAGE_LOG)"
	@if $(MAKE) --no-print-directory -f "$(GOHOST_TOP)" image-build > "$(IMAGE_LOG)" 2>&1; then \
		grep -E '^(Built images/|No private image)' "$(IMAGE_LOG)"; \
	else \
		tail -n 20 "$(IMAGE_LOG)"; \
		printf 'Image build failed. See %s\n' "$(IMAGE_LOG)"; \
		exit 1; \
	fi

image-build: build-go
	$(BUILDER)
	$(BUILD_RUN) '$(BUILD_STEPS) && sh /gohost/src/build/build-kernel.sh image && $(VOLUME_STEP)'
	@$(CHMOD_INITRAMFS)
	chmod 600 "$(IMAGE_BUILT)"
	@if [ -f "$(IMAGE_KEYS)" ]; then chmod 600 "$(IMAGE_KEYS)"; fi

# release-hashes builds the image and ghost for each platform it is released
# for, and prints the SHA-256 of each file a release would hold. The image is
# built with no key list, so the release holds no keys and the private image
# is not built: run make image again afterwards for the checks that use it.
# The same commit gives the same hashes on the Mac and in CI.
RELEASE_DIR = $(GOHOST)/output/release
RELEASE_HASHES = $(GOHOST)/output/log/release-hashes.log
RELEASE_GHOST = darwin/arm64 linux/amd64

release-hashes:
	@$(MAKE) --no-print-directory -f "$(GOHOST_TOP)" image NODE_LIST=
	@mkdir -p "$(RELEASE_DIR)" "$(GOHOST)/output/tmp"
	@for target in $(RELEASE_GHOST); do \
		os=$${target%/*}; arch=$${target#*/}; \
		(cd "$(GOHOST)" && GOTMPDIR="$(GOHOST)/output/tmp" GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 \
			go build -trimpath -mod=readonly -ldflags='-s -w' -o "$(RELEASE_DIR)/ghost-$$os-$$arch" ./ghost) || exit 1; \
	done
	@cp "$(GOHOST)/output/bzImage" "$(GOHOST)/output/initramfs-node.cpio.gz" "$(IMAGE_BUILT)" "$(RELEASE_DIR)/"
	@cd "$(RELEASE_DIR)" && shasum -a 256 bzImage initramfs-node.cpio.gz gohost-linux-$(LINUX_VERSION).img $(foreach t,$(RELEASE_GHOST),ghost-$(subst /,-,$(t))) | tee "$(RELEASE_HASHES)"

# check-reproducible builds the release twice, the second time with no cached
# kernel, GRUB modules, initramfs, image or Go build, and fails if any hash
# differs. The second kernel build is the slow part. Its log is
# output/log/check-reproducible.log.
REPRO_LOG = $(GOHOST)/output/log/check-reproducible.log

check-reproducible:
	@mkdir -p "$(GOHOST)/output/log" "$(GOHOST)/output/tmp"
	@printf 'Building the release twice (log: %s)\n' "$(REPRO_LOG)"
	@{ \
		$(MAKE) --no-print-directory -f "$(GOHOST_TOP)" release-hashes && \
		cp "$(RELEASE_HASHES)" "$(GOHOST)/output/log/release-hashes-first.log" && \
		rm -f "$(GOHOST)/output/bzImage" "$(GOHOST)/output/gen_init_cpio" "$(GOHOST)/output/kernel.hash" \
			"$(GOHOST)/output/initramfs.cpio.gz" "$(GOHOST)/output/initramfs-node.cpio.gz" "$(GOHOST)/output/initramfs-keys.cpio.gz" \
			"$(IMAGE_BUILT)" "$(GOHOST)/output/grub/i386-pc/"*.mod \
			"$(RELEASE_DIR)/"* "$(GOHOST)/gohost/bin/gohost" "$(GOHOST)/gohost/bin/manager" "$(GOHOST)/gohost/bin/proxy" "$(GOHOST)/apps/canary/bin/app" && \
		GOCACHE="$(GOHOST)/output/tmp/go-cache-check" \
			$(MAKE) --no-print-directory -f "$(GOHOST_TOP)" release-hashes; \
	} > "$(REPRO_LOG)" 2>&1 || { tail -n 20 "$(REPRO_LOG)"; printf 'Build failed. See %s\n' "$(REPRO_LOG)"; exit 1; }
	@if diff "$(GOHOST)/output/log/release-hashes-first.log" "$(RELEASE_HASHES)" >> "$(REPRO_LOG)"; then \
		cat "$(RELEASE_HASHES)"; \
		echo "Both builds gave the same hashes."; \
	else \
		diff "$(GOHOST)/output/log/release-hashes-first.log" "$(RELEASE_HASHES)"; \
		echo "The builds differ. See $(REPRO_LOG)"; \
		exit 1; \
	fi

# make upgrade-kernel DRY_RUN=1 only shows the pinned and latest versions.
upgrade-kernel:
	cd "$(GOHOST)" && go run ./src/build/upgrade-kernel/main.go $(if $(DRY_RUN),-dry-run)

# make upgrade-git publishes the latest git as a new git helper, built by the
# git-helper workflow, and pins it: see apps/ghostgit/git/upgrade.sh. Run it on
# main, pushed. GIT_VERSION=<version> picks another git, VERIFY=1 also builds
# it here and compares, REBUILD=1 publishes a new helper of the pinned git and
# DRY_RUN=1 only shows the pinned and latest versions.
upgrade-git:
	$(MAKE) --no-print-directory -C "$(GOHOST)/apps/ghostgit/git" upgrade

CHECK_HTTP_PORT ?= 18081
QEMU_NETWORK = user,restrict=on,ipv6=off
# The random device seeds the kernel's generator. Without one, under QEMU's
# emulated CPU, the app waits for random bytes and never answers.
QEMU_BOOT = qemu-system-x86_64 -accel tcg -m 256M -nographic -no-reboot \
	-kernel "$(GOHOST)/output/bzImage" -initrd "$(GOHOST)/output/initramfs.cpio.gz" -device virtio-rng-pci
QEMU_STATIC_ARGS = console=ttyS0 panic=1 ip=10.0.2.15:::255.255.255.0::eth0:off
QEMU_STATIC = -append "$(QEMU_STATIC_ARGS)" -nic $(QEMU_NETWORK),model=virtio-net-pci
QEMU_DHCP = -append "console=ttyS0 panic=1 ip=dhcp" -nic $(QEMU_NETWORK),model=virtio-net-pci
CHECK_BOOT = cd "$(GOHOST)" && go run ./src/tests/check-boot/main.go

# Boot the disk image from make image with HTTPS and the deploy listener
# forwarded to the Mac. The serial console goes to output/log/qemu-image.log.
# start-image runs QEMU in the background; stop-image shuts it down cleanly.
# They boot the private image, which carries the key list, so the node trusts
# the operator's roots at boot and needs no claim code.
# Both run a copy, output/node-<name>.img, so the image to upload never holds a
# node's key, settings or releases. The copy is made again, as a new node,
# whenever make image has built a newer image.
# To run a second node beside the first, give it its own name and ports:
# IMAGE_NAME=image-b IMAGE_HTTPS_PORT=8444 IMAGE_HTTP_PORT=8481
# IMAGE_DEPLOY_PORT=44679.
IMAGE_HTTPS_PORT ?= 8443
IMAGE_HTTP_PORT ?= 8480
IMAGE_DEPLOY_PORT ?= 44678
IMAGE_NAME ?= image
# The release image, which carries no key list: its nodes wait to be claimed
# with the code on their console.
IMAGE_BUILT = $(GOHOST)/images/gohost-linux-$(LINUX_VERSION).img
# The private image, which make image builds beside it when NODE_LIST names a
# file. It carries the key list, and is never a release file.
IMAGE_KEYS = $(GOHOST)/images/gohost-linux-$(LINUX_VERSION)-keys.img
IMAGE_FILE ?= $(GOHOST)/output/node-$(IMAGE_NAME).img
# Test-only copies have a certificate for app.localhost in the proxy cache.
# The builder from make image has OpenSSL and the ext4 tools.
QEMU_DIR = $(GOHOST)/output/qemu
QEMU_KEYS = $(QEMU_DIR)/node-keys.img
qemu-images:
	@mkdir -p "$(QEMU_DIR)"
	@docker run --rm --network none --platform linux/amd64 --user "$$(id -u):$$(id -g)" \
		-v "$(GOHOST)/images:/images:ro" -v "$(QEMU_DIR):/out" \
		-v "$(GOHOST)/src/tests/qemu/images.sh:/images.sh:ro" gohost-builder sh /images.sh "$(LINUX_VERSION)"

# A new node's disk is the image extended to a sparse 128 MiB, which GoHost
# grows into at its first boot, as on a droplet.
COPY_IMAGE = if [ ! -f "$(QEMU_KEYS)" ]; then \
		printf 'There is no %s. Run make image, with a key list.\n' "$(QEMU_KEYS)"; exit 1; \
	fi; \
	if [ ! -f "$(IMAGE_FILE)" ] || [ "$(QEMU_KEYS)" -nt "$(IMAGE_FILE)" ]; then \
		cp "$(QEMU_KEYS)" "$(IMAGE_FILE)" && chmod 600 "$(IMAGE_FILE)" && \
		dd if=/dev/null of="$(IMAGE_FILE)" bs=1048576 seek=128 count=0 status=none && \
		printf 'Copied %s to %s: this is a new node.\n' "$(QEMU_KEYS)" "$(IMAGE_FILE)"; \
	fi
QEMU_IMAGE_LOG = $(GOHOST)/output/log/qemu-$(IMAGE_NAME).log
QEMU_IMAGE_PID = $(GOHOST)/output/qemu-$(IMAGE_NAME).pid
QEMU_IMAGE_MONITOR = $(GOHOST)/output/qemu-$(IMAGE_NAME).sock
# The guest network is restricted. QEMU_FORWARDS lets a node reach services
# on the Mac, as QEMU guestfwd rules separated by commas, such as
# guestfwd=tcp:10.0.2.100:8081-cmd:nc 127.0.0.1 8081.
QEMU_FORWARDS ?=
comma := ,
# start-image boots two CPUs, so a node is tried with more than one.
QEMU_CPUS ?= 2
# No -no-reboot here: ghost upgrade restarts the node, which must boot again.
QEMU_IMAGE = qemu-system-x86_64 -accel tcg -smp $(QEMU_CPUS) -m 512M -display none \
	-drive file=$(IMAGE_FILE),format=raw,if=virtio \
	-device virtio-rng-pci \
	-nic "user,restrict=on,ipv6=off,model=virtio-net-pci,$(if $(QEMU_FORWARDS),$(QEMU_FORWARDS)$(comma))hostfwd=tcp:127.0.0.1:$(IMAGE_HTTPS_PORT)-:443,hostfwd=tcp:127.0.0.1:$(IMAGE_HTTP_PORT)-:80,hostfwd=tcp:127.0.0.1:$(IMAGE_DEPLOY_PORT)-:44678"

start-image: qemu-images
	@mkdir -p "$(GOHOST)/output/log"
	@if [ -f "$(QEMU_IMAGE_PID)" ] && kill -0 "$$(cat "$(QEMU_IMAGE_PID)")" 2>/dev/null; then \
		printf 'GoHost image is already running (PID %s). Run make stop-image first.\n' "$$(cat "$(QEMU_IMAGE_PID)")"; \
		exit 1; \
	fi
	@rm -f "$(QEMU_IMAGE_PID)" "$(QEMU_IMAGE_MONITOR)"
	@$(COPY_IMAGE)
	@$(QEMU_IMAGE) -daemonize -pidfile "$(QEMU_IMAGE_PID)" \
		-serial file:$(QEMU_IMAGE_LOG) -monitor unix:$(QEMU_IMAGE_MONITOR),server,nowait
	@printf 'GoHost image running in the background: https://app.localhost:%s/ and deploys on 127.0.0.1:%s.\n' "$(IMAGE_HTTPS_PORT)" "$(IMAGE_DEPLOY_PORT)"
	@printf 'Set "https": "app.localhost" in ghost.json. Test certificate: %s/web.crt\n' "$(QEMU_DIR)"
	@printf 'Console log: %s. Stop it with make stop-image.\n' "$(QEMU_IMAGE_LOG)"

stop-image:
	@if [ ! -f "$(QEMU_IMAGE_PID)" ] || ! kill -0 "$$(cat "$(QEMU_IMAGE_PID)")" 2>/dev/null; then \
		rm -f "$(QEMU_IMAGE_PID)" "$(QEMU_IMAGE_MONITOR)"; \
		echo "GoHost image is not running."; \
		exit 0; \
	fi; \
	pid=$$(cat "$(QEMU_IMAGE_PID)"); \
	printf 'system_powerdown\n' | nc -w 1 -U "$(QEMU_IMAGE_MONITOR)" >/dev/null 2>&1; \
	for i in $$(seq 1 30); do kill -0 $$pid 2>/dev/null || break; sleep 0.5; done; \
	if kill -0 $$pid 2>/dev/null; then kill $$pid; echo "GoHost did not power off within 15s; stopped QEMU."; \
	else echo "GoHost image shut down."; fi; \
	rm -f "$(QEMU_IMAGE_PID)" "$(QEMU_IMAGE_MONITOR)"

# Exercise releases on a copy of the private image from make image, which
# carries the key list. check-claim and check-rotate claim copies of the
# release image, which carries none.
# check-deploy shows each feature working once. Each of the others adds a group
# of checks for one kind of change: check-upgrade the kernel and GoHost upgrade
# and the release feed, check-recovery rejected releases, rollback, recovery,
# interrupted uploads and races, and check-claim claiming an unclaimed image.
# check-deploy-extended runs every group, and then check-nodes and
# check-rotate, one after another.
CHECK_DEPLOY = cd "$(GOHOST)" && go run ./src/tests/check-deploy -keys "$(abspath $(NODE_LIST))" -unclaimed "output/qemu/node.img" -volume "$(CHECK_VOLUME)"
CHECK_IMAGE = "output/qemu/node-keys.img"
# CHECK_VOLUME is the empty ext4 disk make image writes for the volume checks.
CHECK_VOLUME = output/check-volume.img

# Run the standard boot and deploy checks with temporary keys, images and
# configuration. No installed ghost or prior image build is required.
.PHONY: check-local
check-local:
	cd "$(GOHOST)" && go run ./src/tests/check-local

# Boot the newest reachable GoHost release or the tag in PREVIOUS_RELEASE,
# then upgrade the running app to the working tree's kernel and initramfs.
.PHONY: check-previous
check-previous:
	cd "$(GOHOST)" && go run ./src/tests/check-local -previous

check-deploy: qemu-images
	$(CHECK_DEPLOY) $(CHECK_IMAGE)

check-upgrade: qemu-images
	$(CHECK_DEPLOY) -check upgrade $(CHECK_IMAGE)

check-recovery: qemu-images
	$(CHECK_DEPLOY) -check recovery $(CHECK_IMAGE)

check-claim: qemu-images
	$(CHECK_DEPLOY) -check claim $(CHECK_IMAGE)

# check-git deploys the git helper and ghostgit, from apps/ghostgit, to a node
# with a volume of its own, larger than the volume checks', and clones and
# pushes through it with this machine's git. The helper is downloaded first,
# and its volume made with Docker the first time.
CHECK_GIT_VOLUME = output/check-git-volume.img

check-git: qemu-images
	$(MAKE) --no-print-directory -C "$(GOHOST)/apps/ghostgit/git" ghost-build
	@if [ ! -f "$(GOHOST)/$(CHECK_GIT_VOLUME)" ]; then \
		$(BUILDER) && \
		docker run --rm --platform linux/amd64 $(BUILD_MOUNTS) gohost-builder sh -c 'truncate -s 384M /gohost/$(CHECK_GIT_VOLUME).tmp && mkfs.ext4 -q -F /gohost/$(CHECK_GIT_VOLUME).tmp && mv /gohost/$(CHECK_GIT_VOLUME).tmp /gohost/$(CHECK_GIT_VOLUME)'; \
	fi
	cd "$(GOHOST)" && go run ./src/tests/check-deploy -keys "$(abspath $(NODE_LIST))" -volume "$(CHECK_GIT_VOLUME)" -check git $(CHECK_IMAGE)

check-deploy-extended: qemu-images
	$(CHECK_DEPLOY) -check all $(CHECK_IMAGE)
	$(MAKE) --no-print-directory check-nodes
	$(MAKE) --no-print-directory check-rotate

# check-nodes boots two copies of the private image as nodes of one app.
check-nodes: qemu-images
	cd "$(GOHOST)" && go run ./src/tests/check-nodes -keys "$(abspath $(NODE_LIST))" $(CHECK_IMAGE)

# check-rotate boots two copies of the release image, with no key list, claims them with
# roots and deploy keys of its own, and rotates every one of them. It reads
# none of the operator's credentials.
check-rotate: qemu-images
	cd "$(GOHOST)" && go run ./src/tests/check-rotate "output/qemu/node.img"

check:
	$(CHECK_BOOT) $(CHECK_HTTP_PORT) $(QEMU_BOOT) $(QEMU_STATIC),hostfwd=tcp:127.0.0.1:$(CHECK_HTTP_PORT)-10.0.2.15:8080

check-dhcp:
	$(CHECK_BOOT) -require-dhcp $(CHECK_HTTP_PORT) $(QEMU_BOOT) $(QEMU_DHCP),hostfwd=tcp:127.0.0.1:$(CHECK_HTTP_PORT)-10.0.2.15:8080

# check-all runs every check of the image from make image, one after
# another, stopping at the first to fail. check-deploy is left out, as
# check-deploy-extended runs all of it first.
CHECK_ALL = $(MAKE) --silent --no-print-directory

check-all:
	@echo "== check: boot"
	@$(CHECK_ALL) check
	@echo "== check-dhcp: boot with DHCP"
	@$(CHECK_ALL) check-dhcp
	@echo "== check-deploy-extended, with check-nodes and check-rotate"
	@$(CHECK_ALL) check-deploy-extended
	@echo "All checks passed."
