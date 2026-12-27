# Resolve paths from this file so other projects can include it.
GOHOST := $(abspath $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST)))))
# The Makefile make was run with, for make to run again.
GOHOST_TOP := $(firstword $(MAKEFILE_LIST))

# Local build overrides stay out of images. Enrolment supplies node settings.
ifeq ($(filter test check-local check-manager check-previous sign-unpushed,$(MAKECMDGOALS)),)
-include $(GOHOST)/.env
endif

# Let unattended checks unlock the deploy key.
ifdef GHOST_PASSPHRASE
export GHOST_PASSPHRASE
endif

# Pin the Go toolchain for reproducible local and CI builds.
GO_TOOLCHAIN := $(shell sed -n 's/^toolchain //p' "$(GOHOST)/go.mod")
ifeq ($(GO_TOOLCHAIN),)
$(error go.mod has no toolchain line)
endif
export GOTOOLCHAIN := $(GO_TOOLCHAIN)

# Default image timestamps to commit time, or zero outside Git.
ifndef SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH := $(or $(shell git -C "$(GOHOST)" log -1 --format=%ct 2>/dev/null),0)
endif
export SOURCE_DATE_EPOCH

# Stamp only clean, exactly tagged builds to prevent image downgrades. CI passes
# the tag explicitly because root cannot query the checkout.
ifndef NODE_RELEASE
NODE_RELEASE := $(filter-out %-dirty,$(shell git -C "$(GOHOST)" describe --exact-match --tags --dirty --match 'r[0-9]*' 2>/dev/null))
endif
GOHOST_LDFLAGS = -s -w -X github.com/ghostlinuxdev/ghostlinux/gohost/$(1)/src/app.builtTag=$(NODE_RELEASE)

LINUX_VERSION ?= 7.4
LINUX_SHA256 ?= 59e4a4492710120c2bbbb4308a230137d40e5c3addfda656ef443153f02c5db6
export LINUX_VERSION LINUX_SHA256
export UPGRADE_MAKE = $(MAKE)

.PHONY: build build-go build-app ghost image image-build release-hashes check-reproducible builders qemu-images start-image stop-image check check-dhcp check-deploy check-upgrade check-recovery check-claim check-git check-deploy-extended check-nodes check-rotate check-all upgrade-kernel upgrade-git

# Only diskless boot checks embed the canary.
build-app:
	mkdir -p "$(GOHOST)/output/tmp"
	GOTMPDIR="$(GOHOST)/output/tmp" $(MAKE) -C "$(GOHOST)/apps/canary" ghost-build

# Use web package fixtures locally. CI also tests the embedded key list. Fall back
# to a writable Go cache in sandboxes.
.PHONY: test
test:
	@set -e; cd "$(GOHOST)"; \
	cache="$$(go env GOCACHE)"; \
	if [ -d "$$cache" ] && [ ! -w "$$cache" ]; then export GOCACHE="$(GOHOST)/output/tmp/go-cache"; fi; \
	go test ./ghost/... ./gohost/... ./src/... ./tests/... \
		./apps/canary/... ./apps/ghostgit/... ./apps/web/src/...

.PHONY: sign-unpushed
sign-unpushed:
	@cd "$(GOHOST)" && sh src/build/sign-unpushed.sh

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
# NODE_LIST supplies the signed public key list for private images. To use your
# own, point it at $(GHOST_CONFIG)/keys/operator.json. Release images omit it.
NODE_LIST ?= $(GOHOST)/keys/operator.json

# Mount inputs and the public key list read-only, excluding credentials. Only
# output/ and images/ are writable. CI reads DOCKER_CACHE and writes it with
# DOCKER_CACHE_SAVE=1.
comma := ,
docker_cache = $(if $(DOCKER_CACHE),--cache-from type=$(DOCKER_CACHE)$(comma)scope=$(1)$(if $(DOCKER_CACHE_SAVE), --cache-to type=$(DOCKER_CACHE)$(comma)mode=max$(comma)scope=$(1)))
# Share one builder across kernel, GRUB, image and helper builds.
BUILDER = docker build --platform linux/amd64 $(call docker_cache,gohost-builder) -t gohost-builder "$(GOHOST)/src/build"

# CI caches the builder separately.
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

# Run steps together to avoid repeated container startup under emulation. Exclude
# SOURCE_DATE_EPOCH from the kernel build because image timestamps aren't part of
# its cache key.
BUILD_RUN = docker run --rm --platform linux/amd64 -e LINUX_VERSION -e LINUX_SHA256 -e SOURCE_DATE_EPOCH $(BUILD_MOUNTS) gohost-builder sh -c
BUILD_STEPS = sh /gohost/src/build/build-kernel.sh grub && env -u SOURCE_DATE_EPOCH sh /gohost/src/build/build-kernel.sh
# Match DigitalOcean's unlabelled whole-disk ext4 volumes.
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

# Compare release hashes across local and CI builds of the same commit. This target
# omits the private image. Rerun make image before checks that require it.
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

# Compare two release builds, clearing kernel, GRUB, initramfs, image and Go caches
# for the second. See output/log/check-reproducible.log.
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

# Run upgrade-git on a pushed main. GIT_VERSION selects a version, VERIFY=1
# compares a local build, REBUILD=1 republishes the pinned version and DRY_RUN=1
# only reports versions.
upgrade-git:
	$(MAKE) --no-print-directory -C "$(GOHOST)/apps/ghostgit/git" upgrade

CHECK_HTTP_PORT ?= 18081
QEMU_NETWORK = user,restrict=on,ipv6=off
# Without a random device, emulated guests can stall waiting for entropy.
QEMU_BOOT = qemu-system-x86_64 -accel tcg -m 256M -nographic -no-reboot \
	-kernel "$(GOHOST)/output/bzImage" -initrd "$(GOHOST)/output/initramfs.cpio.gz" -device virtio-rng-pci
QEMU_STATIC_ARGS = console=ttyS0 panic=1 ip=10.0.2.15:::255.255.255.0::eth0:off
QEMU_STATIC = -append "$(QEMU_STATIC_ARGS)" -nic $(QEMU_NETWORK),model=virtio-net-pci
QEMU_DHCP = -append "console=ttyS0 panic=1 ip=dhcp" -nic $(QEMU_NETWORK),model=virtio-net-pci
CHECK_BOOT = cd "$(GOHOST)" && go run ./tests/check-boot/main.go

# start-image runs a private image copy in the background. stop-image shuts it down
# cleanly. Copies preserve node state until the source image changes, keeping node
# keys out of uploads. For a second node set IMAGE_NAME=image-b
# IMAGE_HTTPS_PORT=8444 IMAGE_HTTP_PORT=8481 IMAGE_DEPLOY_PORT=44679.
IMAGE_HTTPS_PORT ?= 8443
IMAGE_HTTP_PORT ?= 8480
IMAGE_DEPLOY_PORT ?= 44678
IMAGE_NAME ?= image
# Release images require a console claim.
IMAGE_BUILT = $(GOHOST)/images/gohost-linux-$(LINUX_VERSION).img
# Private images include NODE_LIST and must never be published.
IMAGE_KEYS = $(GOHOST)/images/gohost-linux-$(LINUX_VERSION)-keys.img
IMAGE_FILE ?= $(GOHOST)/output/node-$(IMAGE_NAME).img
# Seed test copies only with an app.localhost certificate.
QEMU_DIR = $(GOHOST)/output/qemu
QEMU_KEYS = $(QEMU_DIR)/node-keys.img
qemu-images:
	@mkdir -p "$(QEMU_DIR)"
	@docker run --rm --network none --platform linux/amd64 --user "$$(id -u):$$(id -g)" \
		-v "$(GOHOST)/images:/images:ro" -v "$(QEMU_DIR):/out" \
		-v "$(GOHOST)/tests/qemu/images.sh:/images.sh:ro" gohost-builder sh /images.sh "$(LINUX_VERSION)"

# Extend the disk sparsely to exercise first-boot growth.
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
# The restricted guest can reach host services through comma-separated
# QEMU_FORWARDS rules, e.g. guestfwd=tcp:10.0.2.100:8081-cmd:nc 127.0.0.1 8081.
QEMU_FORWARDS ?=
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

# Most checks use private image copies. Claim and rotation start with keyless
# release images. check-deploy-extended combines deployment, upgrade, recovery and
# claim checks, then runs node and rotation checks.
CHECK_DEPLOY = cd "$(GOHOST)" && go run ./tests/check-deploy -keys "$(abspath $(NODE_LIST))" -unclaimed "output/qemu/node.img" -volume "$(CHECK_VOLUME)"
CHECK_IMAGE = "output/qemu/node-keys.img"
# CHECK_VOLUME is the empty ext4 disk make image writes for the volume checks.
CHECK_VOLUME = output/check-volume.img

# Temporary keys and images avoid requiring a prior build or installed CLI.
.PHONY: check-local
check-local:
	cd "$(GOHOST)" && go run ./tests/check-local

.PHONY: check-manager
check-manager:
	cd "$(GOHOST)" && go run ./tests/check-local -manager

# Upgrade from PREVIOUS_RELEASE or the newest reachable tag to the working tree's
# boot pair.
.PHONY: check-previous
check-previous:
	cd "$(GOHOST)" && go run ./tests/check-local -previous

check-deploy: qemu-images
	$(CHECK_DEPLOY) $(CHECK_IMAGE)

check-upgrade: qemu-images
	$(CHECK_DEPLOY) -check upgrade $(CHECK_IMAGE)

check-recovery: qemu-images
	$(CHECK_DEPLOY) -check recovery $(CHECK_IMAGE)

check-claim: qemu-images
	$(CHECK_DEPLOY) -check claim $(CHECK_IMAGE)

# check-git uses a fresh copy of the same empty volume as check-deploy.
check-git: qemu-images
	$(MAKE) --no-print-directory -C "$(GOHOST)/apps/ghostgit/git" ghost-build
	$(CHECK_DEPLOY) -check git $(CHECK_IMAGE)

check-deploy-extended: qemu-images
	$(CHECK_DEPLOY) -check all $(CHECK_IMAGE)
	$(MAKE) --no-print-directory check-nodes
	$(MAKE) --no-print-directory check-rotate

# check-nodes boots two copies of the private image as nodes of one app.
check-nodes: qemu-images
	cd "$(GOHOST)" && go run ./tests/check-nodes -keys "$(abspath $(NODE_LIST))" $(CHECK_IMAGE)

# Rotate test credentials on two freshly claimed nodes without operator keys.
check-rotate: qemu-images
	cd "$(GOHOST)" && go run ./tests/check-rotate "output/qemu/node.img"

check:
	$(CHECK_BOOT) $(CHECK_HTTP_PORT) $(QEMU_BOOT) $(QEMU_STATIC),hostfwd=tcp:127.0.0.1:$(CHECK_HTTP_PORT)-10.0.2.15:8080

check-dhcp:
	$(CHECK_BOOT) -require-dhcp $(CHECK_HTTP_PORT) $(QEMU_BOOT) $(QEMU_DHCP),hostfwd=tcp:127.0.0.1:$(CHECK_HTTP_PORT)-10.0.2.15:8080

# check-deploy-extended already covers check-deploy.
CHECK_ALL = $(MAKE) --silent --no-print-directory

check-all:
	@echo "== check: boot"
	@$(CHECK_ALL) check
	@echo "== check-dhcp: boot with DHCP"
	@$(CHECK_ALL) check-dhcp
	@echo "== check-deploy-extended, with check-nodes and check-rotate"
	@$(CHECK_ALL) check-deploy-extended
	@echo "== check-git: push, clone and permissions"
	@$(CHECK_ALL) check-git
	@echo "All checks passed."
