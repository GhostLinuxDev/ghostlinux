#!/bin/sh
# Prepare offline copies of the normal disks for QEMU. Only /out is writable
# on the host. The release images and their initramfs stay byte-for-byte intact.
set -eu
umask 077
cd "$(mktemp -d)"
name=app.localhost
base=gohost-linux-$1
test -s "/images/$base.img" || { echo "Run make image first." >&2; exit 1; }

# Keep the same test identity until the source image changes, so that
# start-image can keep the settings and releases on an existing QEMU disk.
if [ /out/web.crt -nt "/images/$base.img" ] && [ /out/web.crt -nt "$0" ] &&
   [ -s /out/node.img ] && openssl x509 -in /out/web.crt -checkend 2592000 -noout >/dev/null; then
	if [ -s "/images/$base-keys.img" ]; then
		[ /out/node-keys.img -nt "/images/$base-keys.img" ] && exit 0
	elif [ ! -f /out/node-keys.img ]; then
		exit 0
	fi
fi

# autocert.DirCache stores the ECDSA key followed by its certificate under
# the DNS name. No test key or special TLS mode is compiled into the proxy.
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
seed "/images/$base.img" /out/node.img
if [ -s "/images/$base-keys.img" ]; then
	seed "/images/$base-keys.img" /out/node-keys.img
else
	rm -f /out/node-keys.img
fi
cp web.crt /out/web.crt
