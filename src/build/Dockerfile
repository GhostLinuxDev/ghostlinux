# Pin the amd64 base digest and Debian snapshot for reproducible local and CI
# builds. Advance DEBIAN_SNAPSHOT for packages and DEBIAN_IMAGE for the base.
ARG DEBIAN_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

FROM ${DEBIAN_IMAGE} AS debian
ARG DEBIAN_SNAPSHOT=20261201T000000Z
# Bootstrap over HTTP before installing CAs. Keep archive signature checks but
# allow expired snapshot metadata.
RUN rm -f /etc/apt/sources.list.d/debian.sources \
    && for suite in bookworm bookworm-updates bookworm-backports; do \
        printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s %s main\n' "$DEBIAN_SNAPSHOT" "$suite"; \
    done > /etc/apt/sources.list \
    && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' "$DEBIAN_SNAPSHOT" >> /etc/apt/sources.list \
    && printf 'Acquire::Retries "5";\n' > /etc/apt/apt.conf.d/80retries

# Use amd64 even under emulation to keep GCC and the kernel tool prefix identical.
FROM debian
# Backported e2fsprogs 1.47.1+ sorts files and honors SOURCE_DATE_EPOCH. Use musl
# for static helpers because glibc can load libraries for user lookups.
RUN apt-get update \
    && apt-get install -y --no-install-recommends bc bison build-essential ca-certificates curl fdisk flex grub-pc-bin libelf-dev libssl-dev musl-tools xz-utils \
    && apt-get install -y --no-install-recommends -t bookworm-backports e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
