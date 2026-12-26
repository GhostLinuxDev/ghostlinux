# Install once with rustup target add x86_64-unknown-linux-musl.
TARGET := x86_64-unknown-linux-musl
export CARGO_TARGET_DIR := $(CURDIR)/build/target
# Include rustup's bin directory so cargo can find rustc.
export PATH := $(PATH):$(HOME)/.cargo/bin
CARGO := $(or $(shell command -v cargo),$(HOME)/.cargo/bin/cargo)

.PHONY: ghost-build test
ghost-build:
	mkdir -p bin
	$(CARGO) build --release --locked --target $(TARGET)
	cp $(CARGO_TARGET_DIR)/$(TARGET)/release/crab bin/app

test:
	$(CARGO) test --locked
