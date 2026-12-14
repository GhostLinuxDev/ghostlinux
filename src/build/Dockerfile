# One image builds everything, for linux/amd64, from one Debian image pinned by digest,
# with packages from one day's snapshot of the Debian archive. So the Mac and CI
# install the same compiler, GRUB, e2fsprogs and CA bundle, and build the same
# files. Move DEBIAN_SNAPSHOT forward to take package updates, such as a new CA
# bundle, and DEBIAN_IMAGE to take a new base image.
ARG DEBIAN_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

FROM ${DEBIAN_IMAGE} AS debian
ARG DEBIAN_SNAPSHOT=20261201T000000Z
# The snapshot is fetched over HTTP, as the image has no CA bundle yet. apt
# checks every file against the archive's signed Release files. The Release
# files of a snapshot are past their expiry date, which apt would refuse.
RUN rm -f /etc/apt/sources.list.d/debian.sources \
    && for suite in bookworm bookworm-updates bookworm-backports; do \
        printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s %s main\n' "$DEBIAN_SNAPSHOT" "$suite"; \
    done > /etc/apt/sources.list \
    && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' "$DEBIAN_SNAPSHOT" >> /etc/apt/sources.list \
    && printf 'Acquire::Retries "5";\n' > /etc/apt/apt.conf.d/80retries

# The one build image: the kernel, GRUB's files, the disk image and static
# helpers such as git are all built in it. It runs on amd64 everywhere, under
# emulation on an Arm Mac, so the compiler is the same build of GCC. On amd64,
# build-essential's GCC answers to the x86_64-linux-gnu- prefix the kernel
# build uses.
FROM debian
# e2fsprogs comes from backports: from 1.47.1, mkfs.ext4 -d adds files in
# sorted order, and takes its times from SOURCE_DATE_EPOCH. musl-tools gives
# musl-gcc, for a helper that must be one static executable: glibc's static
# programs still load its own libraries at run time to look up users.
RUN apt-get update \
    && apt-get install -y --no-install-recommends bc bison build-essential ca-certificates curl fdisk flex grub-pc-bin libelf-dev libssl-dev musl-tools xz-utils \
    && apt-get install -y --no-install-recommends -t bookworm-backports e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
