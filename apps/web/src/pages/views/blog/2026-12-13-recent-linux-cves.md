---
title: Recent Linux CVEs
link: Linux CVEs compared with Ubuntu and Debian
description: The CVEs that apply to Ghost Linux compared with Ubuntu 26.04 and Debian 13 servers.
---

So far in 2026, over **11k** Linux kernel CVEs have been published, nearly twice as many as in all of 2025. At least 581 are rated Critical and 3,561 High severity, and many of the rest have yet to be scored ([Linux CVE Tracker](https://linuxcvetracker.com/cve-statistics/2026/), from NVD). Most are in code your app doesn't need running. This page counts the CVEs that apply to a Ghost Linux node and to stock Ubuntu 26.04 and Debian 13 servers from 1 to 10 December, so they can be compared.

At the time of writing, 13 December 2026, the latest Ghost Linux release is 2026.12.7, which runs Linux 7.3.8. The counts below are for that release, and for Ubuntu and Debian as they were then: each system has had updates since.

<p class="tagline">December 2026, from 1 to 10 December.</p>

|                          | Ubuntu 26.04 | Debian 13 | Ghost Linux 2026.12.7 |
|--------------------------|--------------|-----------|-----------------------|
| Kernel CVEs              |          865 |       785 |                   135 |
| Kernel CVEs applicable   |          825 |       668 |                   133 |
| Kernel CVEs still open   |          757 |       120 |                     0 |
| Userland CVEs            |           29 |        23 |                     0 |
| Userland CVEs applicable |           29 |        20 |                     0 |
| Userland CVEs still open |           21 |        15 |                     0 |
| **Total CVEs**           |      **894** |   **808** |               **135** |
| **Total applicable**     |      **854** |   **688** |               **133** |
| **Total still open**     |      **778** |   **135** |                 **0** |

## What the rows count

CVEs
: The bug is in code the system builds or installs. For the kernel, the code is compiled in, or built as a module, under that system's kernel config.

Applicable
: The bug is present in the version the system runs.

Still open
: Applicable, and no fix has been released for that system: in Ubuntu 26.04's updates, in Debian 13, or in Ghost Linux 2026.12.7.

The Ubuntu server is Ubuntu 26.04's official server cloud image, brought up to date, with the 7.0.0-48 generic kernel. The Debian server is Debian 13's official generic image, built on 9 December, with its 6.12.121 kernel. Both kernels build nearly every driver. Ghost Linux 2026.12.7 runs Linux 7.3.8, built with only the options in [kernel.config](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config).

## The most severe

Two CVEs this month are rated CVSS 9.8, and both are in networking code every Linux server builds, Ghost Linux included. Both can be reached by packets from the network.

<div class="examples">

- [CVE-2026-143522](https://www.cve.org/CVERecord?id=CVE-2026-143522), kernel, CVSS 9.8. Repeated tunnel decapsulation can overflow a packet's 16-bit header offsets, so later header reads use unrelated bytes. Fixed in Ghost Linux 2026.12.7 and in Debian 13, open on Ubuntu 26.04.
- [CVE-2026-143152](https://www.cve.org/CVERecord?id=CVE-2026-143152), kernel, CVSS 9.8. TCP can coalesce several FIN segments into one buffer and lose track of its sequence numbers. Fixed in Ghost Linux 2026.12.7 and in Debian 13, open on Ubuntu 26.04.

</div>

Leaving code out can't help with bugs like these: what helps is running a kernel that has the fix.

## Examples that don't apply to Ghost Linux

Each of these applies to both the Ubuntu and the Debian server. Open means no fix had been released for that system on 10 December.

<div class="examples">

- [CVE-2026-143506](https://www.cve.org/CVERecord?id=CVE-2026-143506), kernel, CVSS 8.8, open on both. The SMB client lets a server grow a write request. Ghost Linux doesn't build the SMB client.
- [CVE-2026-143060](https://www.cve.org/CVERecord?id=CVE-2026-143060), kernel, CVSS 8.1, open on both. The in-kernel SMB server, ksmbd, checks access lists out of order. Ghost Linux doesn't build ksmbd.
- [CVE-2026-143471](https://www.cve.org/CVERecord?id=CVE-2026-143471), kernel, CVSS 7.8, open on both. A race in IPVS, the kernel's load balancer, when connections are deleted. Ghost Linux doesn't build netfilter or IPVS.
- [CVE-2026-143188](https://www.cve.org/CVERecord?id=CVE-2026-143188), kernel, CVSS 7.5, open on both. Kernel TLS can be kept busy by a stream of empty records. Ghost Linux doesn't build kernel TLS: Go handles TLS itself.
- [CVE-2026-143324](https://www.cve.org/CVERecord?id=CVE-2026-143324), kernel, open on both. A BPF arena can be mapped across a boundary it must not cross. Ghost Linux doesn't build the BPF system call, so programs can't make BPF maps.
- [CVE-2026-122155](https://www.cve.org/CVERecord?id=CVE-2026-122155), cloud-init, CVSS 8.5, open on Debian, fixed on Ubuntu. On OpenStack, any local user can read the administrator password and become root. Ghost Linux has no cloud-init.
- [CVE-2026-136270](https://www.cve.org/CVERecord?id=CVE-2026-136270), glibc, CVSS 7.8, fixed on both. An environment variable passed to setuid programs allows privilege escalation. Ghost Linux has no glibc and no setuid programs.
- [CVE-2026-141595](https://www.cve.org/CVERecord?id=CVE-2026-141595), expat, CVSS 7.5, open on Debian, fixed on Ubuntu. A crafted XML document makes the parser slow to a crawl. Ghost Linux has no expat.
- [CVE-2026-120666](https://www.cve.org/CVERecord?id=CVE-2026-120666), OpenSSL, CVSS 6.5, open on Ubuntu, fixed on Debian. AES-SIV can leave data out of authentication while reporting success. Ghost Linux has no OpenSSL.

</div>

## Sources

CVEs and their publish dates come from [NVD](https://nvd.nist.gov/). Debian's status for each CVE comes from the [Debian security tracker](https://security-tracker.debian.org/tracker/), and Ubuntu's from Canonical's [OSV records](https://github.com/canonical/ubuntu-security-notices). For each kernel CVE, the kernel's own [CVE records](https://git.kernel.org/pub/scm/linux/security/vulns.git) name the source files the fix changed and the versions it was fixed in, and the kernel's Makefiles say whether each config compiles those files. Some CVEs published in the last few days are not yet filed under a Debian package, so the newest counts may grow.
