#!/bin/sh
# Builds a static git from /git/build/git-$VERSION.tar.xz into /git/bin/app,
# with musl and a zlib built here from /git/build/zlib-$ZLIB_VERSION.tar.xz.
# Run in GoHost's build image by the Makefile.
set -eu

# zlib first, for musl: Debian's own is built for glibc.
zlib=/tmp/zlib-$ZLIB_VERSION
rm -rf "$zlib" /tmp/zlib-musl
mkdir -p "$zlib"
tar -xJf "/git/build/zlib-$ZLIB_VERSION.tar.xz" -C "$zlib" --strip-components 1
cd "$zlib"
CC=musl-gcc CFLAGS="-O2 -ffile-prefix-map=$zlib=." ./configure --static --prefix=/tmp/zlib-musl
make -j"$(nproc)" install

src=/tmp/git-$VERSION
rm -rf "$src"
mkdir -p "$src"
tar -xJf "/git/build/git-$VERSION.tar.xz" -C "$src" --strip-components 1
cd "$src"

# Only the git binary is built: upload-pack, receive-pack, pack-objects,
# index-pack, init, gc and maintenance are all built into it. The prefix is
# fixed so that the build's own paths stay out of the binary. The fsmonitor
# daemon, which watches a working tree, is left out: a server has none. So is
# git's Rust code, which is optional until git 3.0 and needs cargo to build.
# musl-gcc sees only musl's headers, so the kernel's, which git includes, are
# added after them from Debian's.
make -j"$(nproc)" git \
	prefix=/usr sysconfdir=/etc gitexecdir=/helpers \
	CC=musl-gcc ZLIB_PATH=/tmp/zlib-musl \
	CFLAGS="-O2 -ffile-prefix-map=$src=. -idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu" \
	LDFLAGS="-static" \
	NO_CURL=1 NO_EXPAT=1 NO_OPENSSL=1 NO_PERL=1 NO_PYTHON=1 NO_TCLTK=1 NO_GETTEXT=1 \
	NO_REGEX=NeedsStartEnd NO_INSTALL_HARDLINKS=1 NO_RUST=1 \
	FSMONITOR_DAEMON_BACKEND= FSMONITOR_OS_SETTINGS=

strip git
if ldd git 2>&1 | grep -q '=>'; then
	echo "git is not static:"
	ldd git
	exit 1
fi
./git version
ls -l git
cp git /git/bin/app.tmp
mv /git/bin/app.tmp /git/bin/app
