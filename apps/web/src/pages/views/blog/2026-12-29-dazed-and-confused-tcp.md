---
title: Dazed and Confused by CVE-2026-157840
link: ConfusedTCP, and why Ghost Linux is not affected
description: ConfusedTCP, CVE-2026-157840, lets a remote attacker crash or take over a Linux server which uses IPv6. What to do on Ubuntu and Debian, and why Ghost Linux is not affected, again.
---

ConfusedTCP ([CVE-2026-157840](https://www.cve.org/CVERecord?id=CVE-2026-157840)) was disclosed on 29 December 2026. It is a bug in the kernel's TCP/IP code supporting IPv6 which lets a remote attacker corrupt kernel memory, with no login and no local access. The [write-up](https://agus.red/ConfusedTCP) by Juan Agustin Niccolini says a server is exposed if it supports both IPv4 and IPv6 and has a TCP port open, which describes most web servers.

Ghost Linux is not affected, because it doesn't build IPv6. Releases since 2026.12.13 also run Linux 7.4, which has the fix.

## What is it?

A connection over IPv6 has no IPv4 address, but the kernel's socket has a field for one, so Linux fills it with a placeholder, `127.0.0.6`. Nothing marks it as fake.

Routers send ICMP errors to say a packet was too big, and quote the start of that packet so the kernel can find the connection it came from. Anyone can forge one. If the forged error quotes `127.0.0.6`, the kernel can find an IPv6 connection while handling an IPv4 error, and store an IPv4 route in it. The next time the server sends something on that connection, the IPv6 code reads the route as an IPv6 one, which is larger. It runs off the end and uses what it finds there as a pointer.

The attacker has to guess a value first, but that is within reach:

- A crash took 48 minutes against default nginx on default Ubuntu 24.04, from another cloud server. The attacker's network has to allow spoofed addresses.
- Code execution as root was shown on Debian 13, against a Go server. That test had KASLR turned off and was given the guess for free. Finding it took 16 hours on average in separate tests.

Memory corruption has been possible since Linux 3.6, in 2012. The bug is fixed in 7.4, 7.3.11 and 6.18.71.

## Ubuntu and Debian

At the time of writing neither has a fixed kernel: [Debian](https://security-tracker.debian.org/tracker/CVE-2026-157840) lists 12 and 13 as vulnerable, and [Ubuntu](https://ubuntu.com/security/CVE-2026-157840) has yet to assess it. Until they do, the write-up suggests dropping the forged errors, which no real client sends:

```
sudo iptables -I INPUT ! -i lo -p icmp --icmp-type destination-unreachable -m u32 --u32 "0>>22&0x3C@20=0x7f000006" -j DROP
```

The rule doesn't survive a reboot, and doesn't cover L2TP tunnels over IPv6: see the write-up for those.

## Ghost Linux

This one is closer to home than most. It is in the core of TCP, which every server needs, and a Go server was one of the targets. If Ghost Linux had IPv6 turned on and listened on it, releases before 2026.12.13 would have been vulnerable.

Ghost Linux doesn't turn on IPv6, because the feature doesn't seem worth the extra attack surface and complexity. The kernel is built without `CONFIG_IPV6`, so there are no IPv6 sockets to confuse, and GoHost listens only on IPv4. The cost is that a node can't be reached over IPv6. For now that seems a fair trade while most of the world uses IPv4 or will happily fall back to it if trying IPv6.

Ghost Linux has been patched with the newest kernel since shortly after it came out, so even if it were vulnerable, it would not be now.

## December CVEs so far for Linux

ConfusedTCP is one of over two thousand kernel CVEs published this month. This table counts those published from 1 to 28 December, up to the day before it was disclosed. It is a shorter version of the one in [our post on the start of the month](/blog/recent-linux-cves).

|              | Ubuntu 26.04 | Debian 13 | Ghost Linux 2026.12.15 |
|--------------|--------------|-----------|------------------------|
| Kernel CVEs  |        1,564 |     1,419 |                    272 |
| Applicable   |        1,498 |     1,209 |                    272 |
| Still open   |        1,403 |       395 |                      0 |

A CVE is counted if the system's kernel config builds the code it is in. It is applicable if the bug is in the version that system runs, and still open if no fix had been released for that system by 29 December. Ghost Linux 2026.12.15 runs Linux 7.4.


## Sources

The bug, the tests and the workaround come from the [ConfusedTCP write-up](https://agus.red/ConfusedTCP). Hyunwoo Kim and Juan Agustin Niccolini found it, and Niccolini wrote [the fix](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=10d1066aa67c856816581a4c474dc57db092078e). Ghost Linux's kernel options are in [kernel.config](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config). The CVE counts come from [NVD](https://nvd.nist.gov/), the [kernel's CVE records](https://git.kernel.org/pub/scm/linux/security/vulns.git), the [Debian security tracker](https://security-tracker.debian.org/tracker/) and Canonical's [OSV records](https://github.com/canonical/ubuntu-security-notices).
