#!/bin/sh
# Only /out is writable. Keep release disks and initramfs intact.
set -eu
umask 077
cd "$(mktemp -d)"
name=app.localhost
base=/images/gohost-linux-$1
if [ "$1" = test ]; then
	# Tests mount just the keyless disk. Never inspect a private image.
	base=/node
fi
test -s "$base.img" || { echo "Run make image first." >&2; exit 1; }

# Keep the same identity until the image changes so QEMU disks retain state.
if [ "$1" != test ] && [ /out/web.crt -nt "$base.img" ] && [ /out/web.crt -nt "$0" ] &&
   [ -s /out/node.img ] && openssl x509 -in /out/web.crt -checkend 2592000 -noout >/dev/null; then
	if [ -s "$base-keys.img" ]; then
		[ /out/node-keys.img -nt "$base-keys.img" ] && exit 0
	elif [ ! -f /out/node-keys.img ]; then
		exit 0
	fi
fi

# Match autocert.DirCache's key-then-certificate format without embedding a test
# identity in the proxy.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-days 365 -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
	-addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
	-keyout private -out web.crt
cat private web.crt > cache
seed() {
	# The single ext4 partition starts after the 1 MiB GRUB area.
	dd if="$1" of=fs bs=1M skip=1 status=none
	debugfs -w -f - fs <<END
mkdir /gohost
mkdir /gohost/tls
write cache /gohost/tls/$name
dump /gohost/tls/$name verified
END
	cmp cache verified
	rm verified
	dd if="$1" of="$2.tmp" bs=1M count=1 status=none
	cat fs >> "$2.tmp"
	mv "$2.tmp" "$2"
}
seed "$base.img" /out/node.img
if [ "$1" = test ]; then
	# Reuse the TLS-seeded filesystem. Append the disposable public list and any test override
	# to its boot archive, keeping the unclaimed copy intact.
	debugfs -R 'dump /boot/initramfs.cpio.gz initrd' fs
	test -s initrd
	cat /out/test.cpio.gz >> initrd
	debugfs -w -f - fs <<END
rm /boot/initramfs.cpio.gz
write initrd /boot/initramfs.cpio.gz
dump /boot/initramfs.cpio.gz verified
END
	cmp initrd verified
	sha256sum verified | cut -d' ' -f1 > /out/initramfs.sha256
	dd if="$base.img" of=/out/node-keys.img bs=1M count=1 status=none
	cat fs >> /out/node-keys.img
elif [ -s "$base-keys.img" ]; then
	seed "$base-keys.img" /out/node-keys.img
else
	rm -f /out/node-keys.img
fi
cp web.crt /out/web.crt
