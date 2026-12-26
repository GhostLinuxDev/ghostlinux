#!/bin/sh
set -eu

version=${LINUX_VERSION:?Set LINUX_VERSION in the Makefile}
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
	echo "LINUX_VERSION must be an upstream release such as 7.3 or 7.3.6." >&2
	exit 1
fi
if [ "${1:-}" = grub ]; then
	# The GRUB modules grub.cfg loads, and the modules they need, from the
	# GRUB that makes the image's boot code. The image carries them, and so
	# does GoHost, to put them on the disks of nodes made before grub.cfg
	# loaded them.
	modules=/usr/lib/grub/i386-pc
	out=/gohost/output/grub/i386-pc
	rm -rf /gohost/output/grub
	mkdir -p "$out"
	want="loadenv test"
	while [ -n "$want" ]; do
		next=
		for module in $want; do
			if [ ! -f "$out/$module.mod" ]; then
				cp "$modules/$module.mod" "$out/"
				next="$next $(sed -n "s/^$module: *//p" "$modules/moddep.lst")"
			fi
		done
		want=$(printf '%s\n' $next)
	done
	printf 'Copied GRUB modules: %s\n' "$(ls "$out" | tr '\n' ' ')"
	exit 0
fi
if [ "${1:-}" = image ]; then
	# One image serves every node and every app. It holds the kernel and
	# GoHost, and no key list: a new node waits to be claimed with the code on
	# its console, and takes its operator's keys from ghost enrol. Its app
	# arrives with ghost deploy. This image and its boot file are the release
	# files. With a key list, a private image is built beside it that carries
	# the list, so that a new node trusts its operator's roots at boot. It is
	# never a release file.
	if [ ! -s /gohost/output/initramfs-node.cpio.gz ]; then
		echo "No node initramfs in output. Run make build, which makes it." >&2
		exit 1
	fi
	# build_image writes images/$2 from the node initramfs $1.
	build_image() {
	initramfs=$1
	name=$2
	work=$(mktemp -d)
	cd "$work"
	mkdir -p root/boot/grub
	cp /gohost/output/bzImage root/boot/
	cp "$initramfs" root/boot/initramfs.cpio.gz
	cp /gohost/src/build/grub.cfg root/boot/grub/
	cp -R /gohost/output/grub/i386-pc root/boot/grub/
	# GRUB's environment block: 1024 bytes, with no value set.
	{ printf '# GRUB Environment Block\n'; printf '%999s' '' | tr ' ' '#'; } > root/boot/grub/grubenv
	# The boot disk holds the boot files and room for one release. At its first
	# boot a node grows the partition and filesystem to fill its disk, up to
	# 2 GiB, for its key and settings, its releases and background services, so
	# the image is kept small.
	disk_mib=32

	# Leave a 1 MiB gap for GRUB before the ext4 partition.
	filesystem_mib=$((disk_mib - 1))
	truncate -s "${disk_mib}M" disk.img
	# The same files build the same image. sfdisk and mkfs.ext4 would pick a
	# random disk ID, filesystem UUID and directory hash seed, and mkfs.ext4
	# would stamp the time, so each is fixed. Every node is a copy of the
	# image, so they already shared one of each. SOURCE_DATE_EPOCH, from the
	# commit being built, is the time on the filesystem and on every file in
	# it, and mkfs.ext4 adds the files in sorted order.
	if ! printf '%s\n' "${SOURCE_DATE_EPOCH:-}" | grep -Eq '^[0-9]+$'; then
		echo "Set SOURCE_DATE_EPOCH, as the Makefile does, to the time to give every file in the image." >&2
		exit 1
	fi
	export SOURCE_DATE_EPOCH
	printf 'label: dos\nlabel-id: 0x47484f53\nstart=2048, size=%s, type=83, bootable\n' "$((filesystem_mib * 2048))" | sfdisk disk.img
	truncate -s "${filesystem_mib}M" filesystem.img
	mkfs.ext4 -q -F -L GOHOST -U 2f6a3c1e-5b7d-4e2a-9c4f-6f686f737430 -E hash_seed=8d3e9b52-1c6a-4f0e-b7d4-6f686f737431,root_owner=0:0 -d root filesystem.img
	dd if=filesystem.img of=disk.img bs=1M seek=1 conv=notrunc,sparse status=none

	grub-mkimage -O i386-pc -o core.img -p '(hd0,msdos1)/boot/grub' biosdisk part_msdos ext2 normal linux serial echo
	core_size=$(stat -c %s core.img)
	if [ "$core_size" -le 512 ] || [ "$core_size" -gt $((2047 * 512)) ]; then
		echo "GRUB core image does not fit in sectors 1 through 2047." >&2
		exit 1
	fi
	# GRUB's BIOS boot image starts loading at sector 1 by default.
	# grub-mkimage sets the length of the contiguous core starting there.
	# Write only the boot code in sector 0 to preserve the MBR disk label.
	dd if=/usr/lib/grub/i386-pc/boot.img of=disk.img bs=440 count=1 conv=notrunc status=none
	dd if=core.img of=disk.img bs=512 seek=1 conv=notrunc status=none
	cp disk.img "/gohost/images/$name.tmp"
	cd /gohost/images
	rm -rf "$work"
	digest=$(sha256sum "$name.tmp")
	printf '%s  %s\n' "${digest%% *}" "$name" > "$name.sha256.tmp"
	mv "$name.tmp" "$name"
	mv "$name.sha256.tmp" "$name.sha256"
	printf 'Built images/%s and its SHA-256 checksum.\n' "$name"
	}
	cd /gohost/images
	# Images built before the keyless one took the plain name.
	rm -f "gohost-linux-$version-unclaimed.img" "gohost-linux-$version-unclaimed.img.sha256"
	build_image /gohost/output/initramfs-node.cpio.gz "gohost-linux-$version.img"
	if [ -s /gohost/output/initramfs-keys.cpio.gz ]; then
		build_image /gohost/output/initramfs-keys.cpio.gz "gohost-linux-$version-keys.img"
	else
		# A private image left from an earlier build would not match this one.
		rm -f "gohost-linux-$version-keys.img" "gohost-linux-$version-keys.img.sha256"
		echo "No private image with keys was built: there is no key list."
	fi
	exit 0
fi

checksum=${LINUX_SHA256:?Set LINUX_SHA256 in the Makefile}
if ! printf '%s\n' "$checksum" | grep -Eq '^[0-9a-f]{64}$'; then
	echo "LINUX_SHA256 must be the release archive's SHA-256 from kernel.org." >&2
	exit 1
fi

# The kernel only changes with its release, its checksum, the compiler and
# linker, the configuration step between the BEGIN and END markers, or the
# option lists in
# src/build/kernel.config and src/build/kernel.expected. Reuse the cached kernel and
# gen_init_cpio when those match, and rebuild just the initramfs.
# output/kernel.hash holds the hash of all of those from the last build: it
# is a cache key, not a key that signs anything.
kernel_hash=$( { printf '%s %s %s\n' "$version" "$checksum" "$(uname -m)"; x86_64-linux-gnu-gcc --version | head -n 1; x86_64-linux-gnu-ld --version | head -n 1; sed -n '/^[[:space:]]*# BEGIN kernel config$/,/^[[:space:]]*# END kernel config$/p' "$0"; cat /gohost/src/build/kernel.config /gohost/src/build/kernel.expected; } | sha256sum | cut -d' ' -f1)
if [ -f /gohost/output/bzImage ] && [ -x /gohost/output/gen_init_cpio ] && [ "$(cat /gohost/output/kernel.hash 2>/dev/null)" = "$kernel_hash" ]; then
	echo "Reusing the cached Linux $version kernel."
else
	rm -f /gohost/output/kernel.hash
	base_url=https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x
	archive=linux-$version.tar.xz

	cd /gohost/output
	if [ ! -f "$archive" ]; then
		# Retry any error, as a dropped HTTP/2 stream from the CDN is not one
		# that curl retries by default. The checksum below catches a bad copy.
		curl -fsSL --retry 3 --retry-all-errors "$base_url/$archive" -o "$archive.part"
		printf '%s  %s\n' "$checksum" "$archive.part" | sha256sum -c -
		mv "$archive.part" "$archive"
	else
		printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
	fi
	tar -xf "$archive" -C /tmp

	export ARCH=x86_64 CROSS_COMPILE=x86_64-linux-gnu-
	export KBUILD_BUILD_TIMESTAMP='Thu Jan 1 00:00:00 UTC 1970'
	export KBUILD_BUILD_USER=gohost KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
	cd "/tmp/linux-$version"
	# Apply the GoHost boot configuration to the freshly extracted source.
	# BEGIN kernel config
	# src/build/kernel.config names every option GoHost turns on, and allnoconfig
	# answers no to every other question the kernel asks.
	make KCONFIG_ALLCONFIG=/gohost/src/build/kernel.config allnoconfig
	# END kernel config
	# The kernel works out the rest of its configuration from those options.
	# src/build/kernel.expected holds the whole result of the last build that was
	# looked at, without the compiler's version numbers. A difference stops
	# the build before it compiles anything, so that no option is compiled in
	# or dropped unseen, by a change to the list or by a new Linux release.
	mkdir -p /gohost/output/log
	cp .config /gohost/output/log/kernel-config
	grep '^CONFIG_' .config | grep -Ev '^CONFIG_((AS|CLANG|GCC|LD|LLD|RUSTC|RUSTC_LLVM|PAHOLE)_VERSION|CC_VERSION_TEXT|RUSTC_VERSION_TEXT)=' | LC_ALL=C sort > /gohost/output/log/kernel-options.log
	if ! diff /gohost/src/build/kernel.expected /gohost/output/log/kernel-options.log > /gohost/output/log/kernel-options.diff; then
		echo "The kernel configuration differs from src/build/kernel.expected. Lines marked < are no longer set, and lines marked > are new:" >&2
		cat /gohost/output/log/kernel-options.diff >&2
		echo "If the change is wanted, run: cp output/log/kernel-options.log src/build/kernel.expected" >&2
		exit 1
	fi
	make -j"$(nproc)" bzImage
	cp arch/x86/boot/bzImage /gohost/output/bzImage.tmp
	mv /gohost/output/bzImage.tmp /gohost/output/bzImage
	# Count the source this kernel was built from. Every compiled file has an
	# object file beside it, and each object's .cmd file lists the headers it
	# read. The build's own tools, in scripts and tools, are left out.
	find . -path ./scripts -prune -o -path ./tools -prune -o -name '*.o' -print | sed 's/\.o$//' | while read -r base; do
		for ext in c S; do
			if [ -f "$base.$ext" ]; then
				printf '%s\n' "$base.$ext"
			fi
		done
	done | sort > /tmp/kernel-sources.list
	find . -path ./scripts -prune -o -path ./tools -prune -o -name '.*.o.cmd' -print | xargs cat | tr ' ' '\n' | sed 's|^\./||' | grep '\.h$' | grep -v '^/' | sort -u | while read -r header; do
		if [ -f "$header" ]; then
			printf '%s\n' "$header"
		fi
	done > /tmp/kernel-headers.list
	{
		printf 'Linux %s as GoHost builds it\n' "$version"
		printf '%s source files, %s lines\n' "$(wc -l < /tmp/kernel-sources.list)" "$(xargs cat < /tmp/kernel-sources.list | wc -l)"
		printf '%s headers, %s lines\n' "$(wc -l < /tmp/kernel-headers.list)" "$(xargs cat < /tmp/kernel-headers.list | wc -l)"
		printf '\nSource lines by top folder:\n'
		for folder in $(cut -d/ -f2 /tmp/kernel-sources.list | sort -u); do
			printf '%8s %s\n' "$(grep "^\./$folder/" /tmp/kernel-sources.list | xargs cat | wc -l)" "$folder"
		done | sort -rn
	} > /gohost/output/log/kernel-lines.log
	cat /gohost/output/log/kernel-lines.log
	# Say which option each of those files was built for, to show what
	# turning an option off would save. A failure here does not fail the build.
	if awk -f /gohost/src/build/kernel-option-lines.awk -v root=. -v config=.config < /tmp/kernel-sources.list > /tmp/kernel-option-lines.tsv; then
		{
			printf 'Linux %s as GoHost builds it: source lines by the option that builds them\n' "$version"
			printf 'An estimate from the kernel Makefiles. Each file is counted once, under the nearest\n'
			printf 'option that guards it or its folder. Headers are not counted.\n'
			printf '\n   Lines Files Option\n'
			awk -F'\t' '{ lines[$1] += $2; files[$1]++ } END { for (option in lines) printf "%8d %5d %s\n", lines[option], files[option], option }' /tmp/kernel-option-lines.tsv | sort -rn
			printf '\nAlways built, by top folder:\n'
			awk -F'\t' '$1 == "(always built)" { split($3, part, "/"); lines[part[1]] += $2 } END { for (folder in lines) printf "%8d %s\n", lines[folder], folder }' /tmp/kernel-option-lines.tsv | sort -rn
			printf '\nThe 50 largest files:\n'
			sort -t"$(printf '\t')" -k2,2nr /tmp/kernel-option-lines.tsv | head -n 50 | awk -F'\t' '{ printf "%8d %s  %s\n", $2, $3, $1 }'
		} > /gohost/output/log/kernel-option-lines.log
		echo "Wrote output/log/kernel-option-lines.log."
	else
		echo "Could not work out the source lines for each option." >&2
	fi
	# Use the host tool built with bzImage. Linux 7.4 moved it from usr/ to scripts/.
	cpio_tool=scripts/gen_init_cpio
	if [ ! -x "$cpio_tool" ]; then
		cpio_tool=usr/gen_init_cpio
	fi
	cp "$cpio_tool" /gohost/output/gen_init_cpio.tmp
	mv /gohost/output/gen_init_cpio.tmp /gohost/output/gen_init_cpio
	printf '%s\n' "$kernel_hash" > /gohost/output/kernel.hash
fi
# Three initramfs files share the kernel. The first carries the canary app,
# for make check and make check-dhcp, which boot with no disk. The others are
# a node's, with no app. The node one carries no key list, so a new node waits
# to be claimed with the code on its console; it is the release's boot file,
# and the one ghost upgrade sends. The keys one, built only when make mounts a
# key list, carries the operator's signed key list, so a new node booted from
# the private image trusts its roots at boot. It is never a release file.
/gohost/output/gen_init_cpio -t 0 /gohost/src/build/initramfs.list > /tmp/initramfs.cpio
gzip -n -9 -c /tmp/initramfs.cpio > /gohost/output/initramfs.cpio.gz.tmp
mv /gohost/output/initramfs.cpio.gz.tmp /gohost/output/initramfs.cpio.gz

grep -v '^file /app/app ' /gohost/src/build/initramfs.list > /tmp/initramfs-node.list
cat >> /tmp/initramfs-node.list <<EOF
dir /run/private/deploy 0700 0 0
dir /grub 0755 0 0
dir /grub/i386-pc 0755 0 0
file /grub/grub.cfg /gohost/src/build/grub.cfg 0644 0 0
EOF
# GoHost puts its grub.cfg and GRUB's modules on the boot disk, so that a
# node made before them can fall back from an upgrade.
if ! ls /gohost/output/grub/i386-pc/*.mod > /dev/null 2>&1; then
	echo "No GRUB modules in output/grub. Run make build, which copies them first." >&2
	exit 1
fi
for module in /gohost/output/grub/i386-pc/*.mod; do
	printf 'file /grub/i386-pc/%s %s 0644 0 0\n' "$(basename "$module")" "$module" >> /tmp/initramfs-node.list
done
/gohost/output/gen_init_cpio -t 0 /tmp/initramfs-node.list > /tmp/initramfs-node.cpio
gzip -n -9 -c /tmp/initramfs-node.cpio > /gohost/output/initramfs-node.cpio.gz.tmp
mv /gohost/output/initramfs-node.cpio.gz.tmp /gohost/output/initramfs-node.cpio.gz
# Builds before the node initramfs was keyless named it so.
rm -f /gohost/output/initramfs-unclaimed.cpio.gz

# The build sees no secrets. make mounts only the signed key list, NODE_LIST,
# of public keys, which is all of the keys an image holds.
key_list=/gohost/keys/keys.json
rm -f /gohost/output/initramfs-keys.cpio.gz
if [ ! -s "$key_list" ]; then
	echo "No keys initramfs was built: there is no key list. NODE_LIST, keys/operator.json by default, names no file."
	exit 0
fi
# The keys initramfs is the node one with a second archive after it that
# holds only the key list. The kernel unpacks each gzipped cpio archive in
# turn, so the key list lands in /run/private/deploy, which the node one
# makes, and the node one is not packed a second time.
printf 'file /run/private/deploy/keys.json %s 0400 0 0\n' "$key_list" > /tmp/initramfs-keys.list
/gohost/output/gen_init_cpio -t 0 /tmp/initramfs-keys.list > /tmp/initramfs-keys.cpio
{ cat /gohost/output/initramfs-node.cpio.gz; gzip -n -9 -c /tmp/initramfs-keys.cpio; } > /gohost/output/initramfs-keys.cpio.gz.tmp
mv /gohost/output/initramfs-keys.cpio.gz.tmp /gohost/output/initramfs-keys.cpio.gz
