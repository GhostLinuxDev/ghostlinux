---
title: Dirty Wrap
link: Dirty Wrap, and why Ghost Linux is not affected
description: Dirty Wrap, CVE-2026-145930, lets any local user become root through kernel TLS. Why Ghost Linux is not affected, and what to do on Ubuntu and Debian.
---

Dirty Wrap ([CVE-2026-145930](https://www.cve.org/CVERecord?id=CVE-2026-145930)) was disclosed on 16 December 2026. It is a bug in the kernel's TLS code, often enabled by default, which lets any local user become root. The [write-up](https://agus.red/DirtyWrap) by Juan Agustin Niccolini, who found it with Kyle Zeng and Eddy Tsalolikhin, shows root on default installs of Ubuntu, Debian, RHEL, SLES, Fedora and Amazon Linux, and an escape from a default Docker container on Ubuntu.

Ghost Linux is not affected for several reasons. It doesn't build kernel TLS, it can't load modules, and every release since 2026.12.8 runs Linux 7.3.9, which has the fix anyway.

## What is it?

kTLS lets a program hand TLS encryption to the kernel. For each record it keeps a ring of entries, and each entry points at some memory. Data written with `send()` goes into a buffer the kernel allocated. Data added with `splice()` is not copied: the entry points straight at the file's pages in the page cache. Splicing needs only read access to the file.

`send()` writes wherever the ring's cursor points. A fix in 2023 made splice move the cursor to the next free slot. That wasn't enough. If the next `send()` merges into the entry before, it takes no new slot, the cursor stays on an empty one, and the copy wraps round to the first entry in the ring. That entry can be a page of a file the user can only read.

So an unprivileged user can write into the cached copy of any file they can read, such as `/bin/su`, then run it. The file on disk doesn't change, and a reboot or dropping the page cache puts it back, which also means nothing is left to find afterwards. The exploit uses only sockets, pipes and `splice()`. SELinux in enforcing mode doesn't stop it.

The bug came in with Linux 4.20 in 2018, when kTLS moved to the `sk_msg` interface. It is fixed in mainline by [80a141905909](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=80a141905909ae1f46938180e7fb8c7291363c9a), in 7.4-rc6, and in the stable kernels 6.1.195, 6.6.165, 6.12.122, 6.18.68 and 7.3.9, released on 14 December.

## What it needs

- The `tls` module. Ubuntu loads it on its own: on 26.04 logging in is enough. The bonding driver also pulls it in.
- Or a way to load it. Where `tls` isn't loaded, the exploit loads it from inside an unprivileged user namespace.
- A local process that can make a socket and a pipe and call `splice()`.

## Ubuntu, Debian and the rest

On Ubuntu the first two are already true for every user, so blocking unprivileged user namespaces, or Ubuntu's AppArmor rules for them, doesn't help. Ubuntu 26.04 isn't in the write-up's list of tested systems, but its kernel is in the affected range and it loads `tls` the same way, so expect it to be vulnerable until Ubuntu ships a fixed kernel...

Debian 12 and 13 have fixed kernels, so update and reboot. Ubuntu doesn't yet, and [recommends blocking the `tls` module](https://ubuntu.com/security/CVE-2026-145930) until it does. Don't do that on a server with bonded networking, as it takes the network down. It also stops NFS over TLS, and kTLS in web servers set up to use it, such as nginx or HAProxy.

## Ghost Linux

There are three reasons Ghost Linux isn't vulnerable to this and other vulnerabilities like it:

- Ghost Linux can't load modules. The kernel is built without `CONFIG_MODULES`
- Ghost Linux doesn't build kernel TLS. The kernel is built without `CONFIG_TLS`
- Ghost Linux uses a new kernel, without customisation apart from the [kernel.config](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config), to make upgrading easy.

The lack of features in Ghost Linux does add up to one big feature - fewer vulnerabilities due to less code. Less is more!

## Sources

The bug, the affected systems and the advice for Ubuntu and Debian come from the [Dirty Wrap write-up](https://agus.red/DirtyWrap), the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-145930) and the [kernel's CVE announcement](https://lore.kernel.org/linux-cve-announce/2026121619-CVE-2026-145930-41d3@gregkh/). Ubuntu's patch status comes from [ThreatDefence](https://threatdefence.com/article/dirty-wrap-cve-2026-145930-linux-kernel-tls-patching-hunting) and [The Hacker News](https://thehackernews.com/2026/12/new-linux-dirty-wrap-exploit-lets.html). Ghost Linux's kernel options are in [kernel.config](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config).
