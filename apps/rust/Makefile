# ghost build and ghost deploy run make ghost-build, which writes the app as a
# static Linux executable for x86-64 to bin/app. Install the target once with
# rustup target add x86_64-unknown-linux-musl.
TARGET := x86_64-unknown-linux-musl
export CARGO_TARGET_DIR := $(CURDIR)/build/target
# rustup installs to ~/.cargo/bin, which a shell may not have on its PATH.
export PATH := $(PATH):$(HOME)/.cargo/bin

.PHONY: ghost-build test
ghost-build:
	mkdir -p bin
	cargo build --release --locked --target $(TARGET)
	cp $(CARGO_TARGET_DIR)/$(TARGET)/release/crab bin/app

test:
	cargo test --locked
