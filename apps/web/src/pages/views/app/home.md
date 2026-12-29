---
title: Ghost Linux
tab_title: Ghost Linux: a locked-down Linux distribution for servers
description: A locked-down Linux distribution for servers, with no shell, no ssh, no package manager and no systemd. A 32MB image that runs your app and updates itself.
---

<p class="tagline">Reducing Linux to a well-debugged set of device drivers.</p>

Ghost Linux is a locked-down Linux distribution for servers. It minimises attack surface by taking almost everything out of linux; there is no userland shell, no package manager, no systemd, and no ssh. The kernel is built with only the options a virtual server needs, listed in [kernel.config](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config).

This reduced attack surface makes Ghost Linux more secure by default. See how Ghost Linux compares to Ubuntu and Debian for recent [Linux CVEs](/blog/recent-linux-cves)

There are only three binaries in Ghost Linux apart from your app. A small init daemon called GoHost runs as the first process, PID 1, and supervises everything else on the node. Only ports 443 (https) and 44678 (deploys) are open by default. Other services on the machine are run at a lower privilege level with a read-only filesystem, including your app. A built-in proxy for terminating TLS and rate limiting requests sits in front of your app and GoHost takes care of signed updates for the system and app, so your app can focus on the things it does best.

System updates are applied automatically within a weekly window controlled by the node itself. This ensures that the system remains secure and up-to-date without requiring manual intervention from the operator. Instead of updating your apps with ssh or a package manager, you can use the `ghost` cli over mutual tls or a ci pipeline to deploy signed releases to the node.

## Releases

Releases are listed in [releases.json](/releases.json)

<dl class="releases">
<dt>Stable (most nodes)</dt><dd>{{if .Stable}}{{.Stable}}{{else}}none yet{{end}}</dd>
<dt>Testing (<a href="https://canary.ghostlinux.dev/">canary nodes</a>)</dt><dd>{{if .Testing}}{{.Testing}}{{else}}none yet{{end}}</dd>
</dl>

## References

- [Source code on GitHub](https://github.com/GhostLinuxDev/ghostlinux)
- [Releases on GitHub](https://github.com/GhostLinuxDev/ghostlinux/releases)
- [Security](https://github.com/GhostLinuxDev/ghostlinux/blob/main/SECURITY.md)
- [Current Kernel build configuration](https://github.com/GhostLinuxDev/ghostlinux/blob/main/src/build/kernel.config)

## [Blog](/blog)

<ul>
{{range .Posts}}<li><a href="{{.Path}}">{{.Link}}</a></li>
{{end}}</ul>
